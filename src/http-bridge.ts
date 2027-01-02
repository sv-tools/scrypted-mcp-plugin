import type { HttpRequest, HttpResponse } from '@scrypted/sdk';

// Synthetic origin used when building Web standard Request objects from Scrypted's
// HttpRequest. Scrypted's `url` is path-relative (e.g. "/endpoint/scrypted-mcp/mcp?…"); the
// MCP transport only inspects pathname/searchParams, so the host part doesn't matter as long
// as `new URL(...)` can parse the result.
const SYNTHETIC_ORIGIN = 'http://scrypted-mcp.local';

export interface ToWebRequestOptions {
    // Lets the caller end a long-lived exchange from our side: the SDK tears a
    // subscriptions/listen stream down when its request's signal aborts.
    signal?: AbortSignal;
    // Skip attaching req.body to the Web Request when the caller has already parsed it
    // (and passes `parsedBody` to the MCP transport), avoiding an extra body copy inside
    // Undici's Request stream.
    omitBody?: boolean;
}

export function toWebRequest(req: HttpRequest, opts?: AbortSignal | ToWebRequestOptions): Request {
    const { signal, omitBody } = opts instanceof AbortSignal ? { signal: opts, omitBody: false } : (opts ?? {});
    const method = (req.method ?? 'GET').toUpperCase();
    const url = new URL(req.url ?? '/', SYNTHETIC_ORIGIN).toString();

    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers ?? {})) {
        if (typeof v === 'string') headers.set(k, v);
    }

    // GET/HEAD bodies are forbidden by the Web Fetch spec. Scrypted's bodyParser.text()
    // middleware leaves `body` empty for those methods anyway, so this is just defensive.
    const init: RequestInit = { method, headers, signal };
    if (!omitBody && method !== 'GET' && method !== 'HEAD' && req.body !== undefined) init.body = req.body;
    return new Request(url, init);
}

// Drain a Web ReadableStream<Uint8Array> as an AsyncGenerator<Buffer> for Scrypted's
// sendStream(...). The MCP transport's SSE response keeps the stream open until the
// per-request work finishes; on each yield Scrypted forwards the chunk to the client.
//
// Implemented as a manual AsyncGenerator rather than `async function*` for two reasons:
//   1. Eager setup: the reader is acquired and `opts.signal` is hooked at creation time
//      (including already-aborted signals), so teardown runs even if Scrypted never calls
//      next() or aborts before the first pull.
//   2. Immediate wake on return()/throw()/abort: in an `async function*`, return() queues
//      behind an in-flight `await reader.read()`, stalling teardown until the next chunk or
//      keep-alive ping (up to 15 s). Calling cleanup() directly invokes reader.cancel(),
//      which resolves the suspended read immediately and fires the source's cancel callback.
function readableStreamToBufferGenerator(
    stream: ReadableStream<Uint8Array>,
    opts: StreamResponseOptions = {},
): AsyncGenerator<Buffer, void> {
    const reader = stream.getReader();
    let cleanedUp = false;

    const cleanup = (cancel: boolean) => {
        if (cleanedUp) return;
        cleanedUp = true;
        opts.signal?.removeEventListener('abort', onAbort);
        if (cancel) {
            // Fire-and-forget: cancel() resolves any pending reader.read() immediately and
            // runs the source's cancel callback without blocking generator teardown.
            reader.cancel().catch(() => {});
        }
        try {
            reader.releaseLock();
        } catch {
            // Best-effort: a cancelled stream may already be lock-released.
        }
        opts.onDone?.();
    };

    const onAbort = () => {
        cleanup(true);
    };

    if (opts.signal) {
        if (opts.signal.aborted) {
            onAbort();
        } else {
            opts.signal.addEventListener('abort', onAbort, { once: true });
        }
    }

    const generator: AsyncGenerator<Buffer, void> = {
        async next(): Promise<IteratorResult<Buffer, void>> {
            while (!cleanedUp) {
                let result: ReadableStreamReadResult<Uint8Array>;
                try {
                    result = await reader.read();
                } catch (e) {
                    const wasCleanedUp = cleanedUp;
                    cleanup(true);
                    if (wasCleanedUp) return { value: undefined, done: true };
                    throw e;
                }
                if (result.done) {
                    cleanup(false);
                    return { value: undefined, done: true };
                }
                if (cleanedUp) return { value: undefined, done: true };
                const { value } = result;
                if (value && value.byteLength > 0) {
                    return { value: Buffer.from(value.buffer, value.byteOffset, value.byteLength), done: false };
                }
            }
            return { value: undefined, done: true };
        },
        async return(): Promise<IteratorResult<Buffer, void>> {
            cleanup(true);
            return { value: undefined, done: true };
        },
        async throw(err?: unknown): Promise<IteratorResult<Buffer, void>> {
            cleanup(true);
            throw err;
        },
        [Symbol.asyncIterator]() {
            return generator;
        },
        async [Symbol.asyncDispose](): Promise<void> {
            cleanup(true);
        },
    };

    return generator;
}

function headersToPlain(headers: Headers): Record<string, string> {
    const out: Record<string, string> = {};
    headers.forEach((value, key) => {
        out[key] = value;
    });
    return out;
}

// Forward a Web standard Response to a Scrypted HttpResponse. Streamed bodies (SSE) keep the
// HTTP response open and pump chunks; non-streamed responses buffer the whole body once and
// send it as a single send() call. We pick branches off Content-Type rather than off whether
// `body` is non-null — every Response has a ReadableStream, including 1-byte JSON ones, so
// "is it streaming?" really means "did we negotiate text/event-stream?".
//
export interface StreamResponseOptions {
    // Runs once the response is over: for a stream, when it ends or the client goes away
    // (sendStream isn't awaited, so returning from fromWebResponse says nothing about that);
    // otherwise right after the send.
    onDone?: () => void;
    // Aborting it ends a streamed response from our side.
    signal?: AbortSignal;
}

export async function fromWebResponse(
    response: Response,
    httpResponse: HttpResponse,
    opts: StreamResponseOptions = {},
): Promise<void> {
    const code = response.status;
    const headers = headersToPlain(response.headers);
    const contentType = response.headers.get('content-type') ?? '';
    const isSse = contentType.toLowerCase().includes('text/event-stream');

    if (isSse && response.body) {
        httpResponse.sendStream(readableStreamToBufferGenerator(response.body, opts), { code, headers });
        return;
    }

    try {
        if (response.body) {
            const buf = Buffer.from(await response.arrayBuffer());
            httpResponse.send(buf, { code, headers });
            return;
        }
        httpResponse.send('', { code, headers });
    } finally {
        opts.onDone?.();
    }
}

// Convenience for our own OAuth handlers — they build a Response, this hands it to Scrypted.
// Same shape as fromWebResponse, but accepting the raw pieces so callers don't have to
// construct a Response just to immediately tear it back down.
export function sendJson(
    httpResponse: HttpResponse,
    code: number,
    body: unknown,
    extraHeaders?: Record<string, string>,
) {
    httpResponse.send(JSON.stringify(body), {
        code,
        headers: { 'Content-Type': 'application/json', ...(extraHeaders ?? {}) },
    });
}

export function sendText(
    httpResponse: HttpResponse,
    code: number,
    body: string,
    extraHeaders?: Record<string, string>,
) {
    httpResponse.send(body, {
        code,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', ...(extraHeaders ?? {}) },
    });
}

export function sendHtml(
    httpResponse: HttpResponse,
    code: number,
    body: string,
    extraHeaders?: Record<string, string>,
) {
    httpResponse.send(body, {
        code,
        headers: { 'Content-Type': 'text/html; charset=utf-8', ...(extraHeaders ?? {}) },
    });
}

export function sendRedirect(httpResponse: HttpResponse, location: string) {
    httpResponse.send('', { code: 302, headers: { Location: location } });
}
