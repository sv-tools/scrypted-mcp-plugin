import type { ServerNotifier } from '@modelcontextprotocol/server';
import type { EventListenerRegister } from '@scrypted/sdk';
import { systemManager } from './scrypted';

// Per-device resources a client can watch on a `subscriptions/listen` stream
// (resourceSubscriptions). When a device changes we publish
// `notifications/resources/updated` for its URIs and the client re-reads them. The listen
// router matches URIs exactly, so the read side and the notify side must both build URIs
// through these helpers.
export const DEVICE_STATE_URI_TEMPLATE = 'scrypted://device/{id}/state';
export const DEVICE_EVENTS_URI_TEMPLATE = 'scrypted://device/{id}/events';

export function deviceStateUri(id: string): string {
    return `scrypted://device/${id}/state`;
}

export function deviceEventsUri(id: string): string {
    return `scrypted://device/${id}/events`;
}

// Cap watched URIs per listen stream so a client cannot bloat in-memory watcher maps.
export const MAX_URIS_PER_STREAM = 256;

const DEVICE_RESOURCE_URI_RE = /^scrypted:\/\/device\/([^/?#]+)\/(state|events)$/;

export function parseDeviceResourceUri(uri: string): { id: string; kind: 'state' | 'events' } | undefined {
    const m = DEVICE_RESOURCE_URI_RE.exec(uri);
    if (!m) return undefined;
    return { id: m[1], kind: m[2] as 'state' | 'events' };
}

// Upper bound on concurrently open listen streams, passed to createMcpHandler as
// maxSubscriptions. Each stream is one SSE response, and on Scrypted < 0.148.0 each one
// leaks a cluster connection when it closes (#89), so keep the ceiling low.
export const MAX_LISTEN_STREAMS = 16;

// How many recent events each watched device keeps, and how big one event's data may be once
// serialized. Detections and similar payloads can be large; anything over the cap is
// replaced by a marker rather than truncated mid-JSON.
export const EVENT_LOG_SIZE = 50;
const EVENT_DATA_MAX_CHARS = 4096;

// How often the device list is diffed for adds and removes while any stream is open.
// Scrypted has no single "device added/removed" event we can rely on here, and diffing the
// keys of the in-memory system state is cheap.
const DEVICE_LIST_POLL_MS = 30_000;

export interface DeviceEvent {
    time: number;
    interface?: string;
    property?: string;
    data: unknown;
}

interface WatchedEntry {
    readonly uri: string;
    readonly id: string;
    readonly kind: 'state' | 'events';
}

// One open subscriptions/listen stream, as seen from outside the SDK. The SDK owns the wire
// side; we only need to know who opened it, what it watches, and how to close it.
interface ListenStream {
    readonly clientId: string;
    readonly entries: readonly WatchedEntry[];
    readonly controller: AbortController;
    expiry?: ReturnType<typeof setTimeout>;
}

export interface ListenHandle {
    // Pass as the Web Request's signal: aborting it makes the SDK tear the stream down.
    signal: AbortSignal;
    // Call once the response is finished (stream ended, client gone, or request rejected).
    // Idempotent.
    done: () => void;
}

type Notifier = Pick<ServerNotifier, 'resourceUpdated' | 'resourcesChanged'>;

function jsonSafe(data: unknown): unknown {
    if (data === undefined || data === null) return null;
    const t = typeof data;
    if (t === 'boolean') return data;
    if (t === 'number') return Number.isFinite(data) ? data : null;
    if (t === 'string') {
        return (data as string).length > EVENT_DATA_MAX_CHARS
            ? { truncated: true, chars: (data as string).length }
            : data;
    }
    if (t === 'bigint') return String(data);
    if (t === 'symbol' || t === 'function') return null;
    if (Buffer.isBuffer(data) || ArrayBuffer.isView(data)) {
        return { binary: true, bytes: data.byteLength };
    }
    if (data instanceof ArrayBuffer) {
        return { binary: true, bytes: data.byteLength };
    }
    try {
        const text = JSON.stringify(data);
        if (text === undefined) return null;
        if (text.length > EVENT_DATA_MAX_CHARS) return { truncated: true, chars: text.length };
        return JSON.parse(text);
    } catch {
        return String(data);
    }
}

// Bridges Scrypted device events onto the MCP handler's change-event bus, and does nothing
// while nobody is listening.
//
// The plugin registers every subscriptions/listen request here before handing it to the
// SDK. The first open stream starts one systemManager.listen() (plus the device-list poll);
// the last one to close stops it. A device's event buffer exists only while some open
// stream watches that device's events URI, so nothing is recorded for devices nobody asked
// about, and the buffer is dropped when the last watcher goes.
//
// Notifications are coalesced per URI: sensors can fire many times a second, so the first
// change opens a short window, later changes ride along, and one notification goes out when
// it closes. A notification only says "re-read this", and every event still lands in the
// buffer, so dropping the intermediate notifications loses nothing.
export class DeviceEventSource {
    private register?: EventListenerRegister;
    private poll?: ReturnType<typeof setInterval>;
    private knownIds = new Set<string>();
    private readonly streams = new Set<ListenStream>();
    // How many open streams watch each URI. Drives which buffers exist and which events
    // are worth publishing at all.
    private readonly watchers = new Map<string, number>();
    // Per-device watch counts so onEvent() skips unwatched devices with a single Map lookup
    // instead of allocating template URI strings on every Scrypted event.
    private readonly watchedDevices = new Map<string, { state: number; events: number }>();
    private readonly logs = new Map<string, DeviceEvent[]>();
    private readonly pending = new Map<string, ReturnType<typeof setTimeout>>();

    constructor(
        private readonly notify: () => Notifier,
        private readonly console: Console,
        private readonly coalesceMs = 250,
    ) {}

    get openStreams(): number {
        return this.streams.size;
    }

    // Register a listen stream. `expiresAtSec` is the access token's expiry (JWT `exp`); the
    // stream is closed then, since nothing re-checks the token on an open stream.
    open(clientId: string, uris: readonly string[], expiresAtSec?: number): ListenHandle {
        const entries: WatchedEntry[] = [];
        const seen = new Set<string>();
        for (const uri of uris) {
            if (entries.length >= MAX_URIS_PER_STREAM) break;
            if (seen.has(uri)) continue;
            const parsed = parseDeviceResourceUri(uri);
            if (!parsed) continue;
            seen.add(uri);
            entries.push({ uri, id: parsed.id, kind: parsed.kind });
        }
        const stream: ListenStream = { clientId, entries, controller: new AbortController() };
        this.streams.add(stream);
        for (const entry of stream.entries) {
            this.watchers.set(entry.uri, (this.watchers.get(entry.uri) ?? 0) + 1);
            let counts = this.watchedDevices.get(entry.id);
            if (!counts) {
                counts = { state: 0, events: 0 };
                this.watchedDevices.set(entry.id, counts);
            }
            counts[entry.kind]++;
        }
        if (expiresAtSec !== undefined) {
            const ms = Math.max(0, expiresAtSec * 1000 - Date.now());
            stream.expiry = setTimeout(() => this.end(stream), ms);
            stream.expiry.unref();
        }
        this.startPoll();
        if (this.watchers.size > 0) this.startListener();
        let finished = false;
        return {
            signal: stream.controller.signal,
            done: () => {
                if (finished) return;
                finished = true;
                this.release(stream);
            },
        };
    }

    // Close open streams: all of them, or those whose client matches. Bookkeeping is released
    // right away rather than when the response finishes, so it can't hinge on Scrypted
    // iterating the stream; the later done() is then a no-op.
    close(match: (clientId: string) => boolean = () => true): number {
        let n = 0;
        for (const stream of [...this.streams]) {
            if (!match(stream.clientId)) continue;
            this.end(stream);
            n++;
        }
        return n;
    }

    private end(stream: ListenStream): void {
        stream.controller.abort();
        this.release(stream);
    }

    // Recent events for one device, oldest first, or undefined when no open stream watches
    // its events URI (so nothing is being recorded).
    recentEvents(id: string): DeviceEvent[] | undefined {
        if (!this.watchedDevices.get(id)?.events) return undefined;
        const log = this.logs.get(id);
        return log ? [...log] : [];
    }

    private release(stream: ListenStream): void {
        if (!this.streams.delete(stream)) return;
        if (stream.expiry) clearTimeout(stream.expiry);
        for (const entry of stream.entries) {
            const n = (this.watchers.get(entry.uri) ?? 1) - 1;
            if (n > 0) {
                this.watchers.set(entry.uri, n);
            } else {
                this.watchers.delete(entry.uri);
                const timer = this.pending.get(entry.uri);
                if (timer) clearTimeout(timer);
                this.pending.delete(entry.uri);
            }
            const counts = this.watchedDevices.get(entry.id);
            if (counts) {
                counts[entry.kind] = Math.max(0, counts[entry.kind] - 1);
                if (counts.events === 0) this.logs.delete(entry.id);
                if (counts.state === 0 && counts.events === 0) this.watchedDevices.delete(entry.id);
            }
        }
        if (this.watchers.size === 0) this.stopListener();
        if (this.streams.size === 0) this.stop();
    }

    private startPoll(): void {
        if (this.poll) return;
        this.knownIds = this.currentIds();
        this.poll = setInterval(() => this.checkDeviceList(), DEVICE_LIST_POLL_MS);
        this.poll.unref();
    }

    private startListener(): void {
        if (this.register) return;
        this.register = systemManager.listen((source, details, data) => {
            const id = source?.id;
            if (id) this.onEvent(id, details, data);
        });
    }

    private stopListener(): void {
        this.register?.removeListener();
        this.register = undefined;
    }

    private stop(): void {
        this.stopListener();
        if (this.poll) clearInterval(this.poll);
        this.poll = undefined;
        for (const timer of this.pending.values()) clearTimeout(timer);
        this.pending.clear();
        this.watchers.clear();
        this.watchedDevices.clear();
        this.logs.clear();
    }

    private onEvent(
        id: string,
        details: { eventTime?: number; eventInterface?: string; property?: string },
        data: unknown,
    ) {
        const watched = this.watchedDevices.get(id);
        if (!watched) return;
        if (watched.events > 0) {
            let log = this.logs.get(id);
            if (!log) {
                log = [];
                this.logs.set(id, log);
            }
            log.push({
                time: details?.eventTime ?? Date.now(),
                interface: details?.eventInterface,
                property: details?.property,
                data: jsonSafe(data),
            });
            if (log.length > EVENT_LOG_SIZE) log.splice(0, log.length - EVENT_LOG_SIZE);
            this.schedule(deviceEventsUri(id));
        }
        // Only property changes alter what the state resource returns.
        if (details?.property && watched.state > 0) this.schedule(deviceStateUri(id));
    }

    private currentIds(): Set<string> {
        return new Set(Object.keys(systemManager.getSystemState()));
    }

    private checkDeviceList(): void {
        const ids = this.currentIds();
        const changed = ids.size !== this.knownIds.size || [...ids].some(id => !this.knownIds.has(id));
        if (!changed) return;
        this.knownIds = ids;
        this.publish(n => n.resourcesChanged());
    }

    private schedule(uri: string): void {
        if (this.pending.has(uri)) return;
        const timer = setTimeout(() => {
            this.pending.delete(uri);
            this.publish(n => n.resourceUpdated(uri));
        }, this.coalesceMs);
        timer.unref();
        this.pending.set(uri, timer);
    }

    private publish(send: (n: Notifier) => void): void {
        try {
            send(this.notify());
        } catch (e) {
            this.console.error('[scrypted-mcp] change-event publish failed:', e);
        }
    }
}
