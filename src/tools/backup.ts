import { constants as bufferConstants } from 'node:buffer';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
    acceptedContent,
    inputRequired,
    inputResponse,
    type RequestStateCodec,
    type ServerContext,
} from '@modelcontextprotocol/server';
import { getComponent, isExpectedDisconnectError } from '../scrypted';

interface BackupComponent {
    createBackup(): Promise<Buffer>;
    restore(b: Buffer): Promise<void>;
}

// The exact phrase a caller must pass in `confirm` to arm the destructive path. Bundled
// here (rather than in a description string) so the description and the check can't drift.
const RESTORE_TRIPWIRE = 'RESTORE FROM BACKUP';

// Maximum raw backup size that can be base64-encoded inside a single V8 string without
// hitting RangeError. Base64 inflates by 4/3, and the resulting blob also sits inside a
// JSON-RPC envelope, so leave 1 MiB of headroom under V8's MAX_STRING_LENGTH (~512 MiB).
export const MAX_INLINE_BACKUP_BYTES = Math.floor((bufferConstants.MAX_STRING_LENGTH - 1024 * 1024) / 4) * 3;
export const MAX_MAX_RESTORE_MB = Math.floor(MAX_INLINE_BACKUP_BYTES / (1024 * 1024));

// Default ceiling on accepted restore payload size. A typical Scrypted backup is a few MB
// to ~100MB; capped at MAX_INLINE_BACKUP_BYTES (~383 MiB) because the base64 payload travels
// inside a single V8 string. The limit is configurable via the plugin's Settings tab
// (max_restore_mb); this constant is the default when the setting is missing or invalid.
// Without any cap, a buggy or malicious client could send an oversized base64 string and OOM
// the plugin before we even get to the elicitation prompt.
export const DEFAULT_MAX_RESTORE_BYTES = MAX_MAX_RESTORE_MB * 1024 * 1024;
export const MIN_MAX_RESTORE_BYTES = 1024 * 1024; // 1MB floor — anything smaller is degenerate

const BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;
const CANONICAL_PAD2_LAST = /[AQgw]/;
const CANONICAL_PAD1_LAST = /[AEIMQUYcgkosw048]/;

function timestampSlug() {
    return new Date().toISOString().replace(/[:.]/g, '-');
}

// Strict base64 decode. `Buffer.from(s, 'base64')` is famously lenient — it silently drops
// whitespace, ignores non-base64 chars after the first invalid one, and accepts unpadded
// input. For a destructive `restore_backup` call we want the inverse: refuse early if the
// input doesn't match RFC 4648 standard base64 verbatim (with padding), so we never stage
// silently-truncated bytes and call `backup.restore()` on them.
function strictBase64Decode(input: string, maxBytes: number): Buffer {
    // base64 inflates by 4/3 plus padding/whitespace slack. Reject the string before we
    // even allocate the decoded Buffer so a 5GB payload doesn't get materialized.
    const maxBase64Len = Math.ceil((maxBytes * 4) / 3) + 4;
    if (input.length > maxBase64Len) {
        throw new Error(
            `backupBase64 length ${input.length} exceeds maximum of ${maxBase64Len} (decoded cap ${maxBytes} bytes)`,
        );
    }
    if (!BASE64_PATTERN.test(input)) {
        throw new Error('backupBase64 contains characters that are not standard base64 (RFC 4648)');
    }
    if (input.length === 0 || input.length % 4 !== 0) {
        throw new Error('backupBase64 length must be a positive multiple of 4 (with padding)');
    }
    // O(1) canonical trailing-pad-bits check (RFC 4648 §3.5). With the charset and multiple-of-4
    // checks above, every 4-char quantum is bijective except unused pad bits in the final
    // quantum: `==` leaves 4 pad bits (last data char must be in [AQgw]) and `=` leaves 2 pad
    // bits (last data char must be in [AEIMQUYcgkosw048]). Avoids re-encoding the full buffer
    // to a duplicate base64 string just to verify round-trip fidelity.
    const pad = input.endsWith('==') ? 2 : input.endsWith('=') ? 1 : 0;
    if (pad === 2 && !CANONICAL_PAD2_LAST.test(input[input.length - 3])) {
        throw new Error('backupBase64 has non-zero trailing padding bits; the input is malformed');
    }
    if (pad === 1 && !CANONICAL_PAD1_LAST.test(input[input.length - 2])) {
        throw new Error('backupBase64 has non-zero trailing padding bits; the input is malformed');
    }
    const decodedBytes = (input.length / 4) * 3 - pad;
    if (decodedBytes > maxBytes) {
        throw new Error(`decoded backup is ${decodedBytes} bytes; maximum is ${maxBytes}`);
    }
    const buf = Buffer.from(input, 'base64');
    // Belt-and-braces post-decode check.
    if (buf.length > maxBytes) {
        throw new Error(`decoded backup is ${buf.length} bytes; maximum is ${maxBytes}`);
    }
    return buf;
}

export const createBackupInput = z.object({});

function toBuffer(raw: unknown): Buffer {
    if (Buffer.isBuffer(raw)) return raw;
    if (ArrayBuffer.isView(raw)) return Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
    return Buffer.from(raw as ArrayBufferLike);
}

export async function createBackup() {
    const backup = await getComponent<BackupComponent>('backup');
    const buf = await backup.createBackup();
    // RPC peer hands us back a Buffer or Uint8Array masquerading as one. Wrap views zero-copy
    // so downstream Buffer.toString('base64') sees a real Buffer without doubling memory.
    const data = toBuffer(buf);

    if (data.length > MAX_INLINE_BACKUP_BYTES) {
        throw new Error(
            `backup is ${data.length} bytes (~${Math.round(data.length / (1024 * 1024))} MiB), exceeding the inline base64 limit of ${MAX_INLINE_BACKUP_BYTES} bytes (~${MAX_MAX_RESTORE_MB} MiB); download the backup directly from the Scrypted UI instead`,
        );
    }

    const sha256 = createHash('sha256').update(data).digest('hex');
    const summary = { bytes: data.length, sha256 };

    // Synthetic URI — we no longer stage a tmp file on the Scrypted host, so there's no
    // filesystem path to reference. The agent saves the inline blob wherever it wants on
    // its own box. Keep the URI distinct per snapshot so clients can't confuse two
    // backups taken in the same session.
    const uri = `scrypted:backup/${timestampSlug()}.zip`;

    // Returned shape is consumed by the wrap() raw-content path in main.ts. The first block
    // is a JSON summary (size + sha256 for verification); the second carries the actual ZIP
    // bytes inline as a base64 blob.
    return {
        content: [
            { type: 'text' as const, text: JSON.stringify(summary, null, 2) },
            {
                type: 'resource' as const,
                resource: {
                    uri,
                    mimeType: 'application/zip',
                    blob: data.toString('base64'),
                },
            },
        ],
    };
}

export const restoreBackupInput = z.object({
    backupBase64: z
        .string()
        .min(1)
        .describe(
            'The backup ZIP, base64-encoded. The MCP host decodes it in memory and hands the bytes directly to Scrypted to restore — no tmp file is staged on the host.',
        ),
    confirm: z
        .string()
        .describe(
            `Confirmation tripwire. Must be the exact string: "${RESTORE_TRIPWIRE}". Independent of the user's elicitation response.`,
        ),
});

// What restore_backup carries between its two rounds. Sealed by the request-state codec
// (HMAC, bound to the method and OAuth client, short TTL), so on the confirming round it proves
// this server asked about exactly this payload.
export type RestoreState = { step: 'awaiting-confirm'; sha256: string; bytes: number };

const RESTORE_CONFIRM_SCHEMA = z.object({ confirm: z.enum(['RESTORE', 'CANCEL']) });

function text(result: unknown) {
    return { content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }] };
}

// Two rounds. The first call validates the payload and returns an input request asking the
// user to confirm, along with a sealed requestState. The client shows the prompt and retries
// with the answer. A confirmation only counts when it arrives with that state: an "accept" the
// client sends on its own, without the state, just gets the prompt again. `getMaxBytes` reads
// the size cap from plugin settings on each call, so a Settings change applies immediately.
export function makeRestoreBackupHandler(state: RequestStateCodec<RestoreState>, getMaxBytes: () => number) {
    return async function restoreBackup(args: z.infer<typeof restoreBackupInput>, ctx: ServerContext) {
        try {
            if (args.confirm !== RESTORE_TRIPWIRE)
                throw new Error(
                    `confirm must equal "${RESTORE_TRIPWIRE}" verbatim. The agent must surface this confirmation to the user before calling restore_backup.`,
                );

            // Decode in memory; never staged to disk. The bytes came from the client to begin
            // with, so a re-upload on retry is cheap, and skipping tmp avoids accumulating
            // multi-MB ZIPs across failed or cancelled restore attempts.
            const maxBytes = Math.min(
                MAX_INLINE_BACKUP_BYTES,
                Math.max(MIN_MAX_RESTORE_BYTES, Math.floor(getMaxBytes()) || DEFAULT_MAX_RESTORE_BYTES),
            );
            const data = strictBase64Decode(args.backupBase64, maxBytes);
            if (data.length === 0) throw new Error('backupBase64 decoded to zero bytes');
            const sha256 = createHash('sha256').update(data).digest('hex');

            // Verified by ServerOptions.requestState.verify before we get here, so a present
            // state was minted by this server, for this client, within the TTL.
            const pending = ctx.mcpReq.requestState<RestoreState>();
            if (pending?.step !== 'awaiting-confirm') {
                return inputRequired({
                    inputRequests: {
                        confirm: inputRequired.elicit({
                            message: [
                                `About to restore Scrypted from a ${data.length}-byte ZIP (sha256=${sha256}).`,
                                'This will kill the running Scrypted server, wipe the existing database and all installed plugin files,',
                                'then extract the backup and restart. Plugins will be reinstalled from npm on first boot.',
                                'Choose RESTORE to proceed or CANCEL to abort.',
                            ].join(' '),
                            requestedSchema: {
                                type: 'object',
                                properties: {
                                    confirm: {
                                        type: 'string',
                                        title: 'Confirm restore',
                                        description: 'Choose RESTORE to proceed or CANCEL to abort.',
                                        enum: ['RESTORE', 'CANCEL'],
                                    },
                                },
                                required: ['confirm'],
                            },
                        }),
                    },
                    requestState: await state.mint({ step: 'awaiting-confirm', sha256, bytes: data.length }, ctx),
                });
            }

            // The confirmation covers one specific payload. A different blob on the retry means
            // the user never saw a prompt for it.
            if (pending.sha256 !== sha256)
                return text({ restored: false, reason: 'backup changed after the confirmation prompt; start again' });

            const answer = inputResponse(ctx.mcpReq.inputResponses, 'confirm');
            if (answer.kind !== 'elicit') return text({ restored: false, reason: 'no confirmation received' });
            if (answer.action !== 'accept')
                return text({
                    restored: false,
                    reason: answer.action === 'decline' ? 'user declined' : 'user cancelled',
                });
            const confirmed = acceptedContent(ctx.mcpReq.inputResponses, 'confirm', RESTORE_CONFIRM_SCHEMA);
            if (confirmed?.confirm !== 'RESTORE')
                return text({ restored: false, reason: `user did not confirm (got: ${String(confirmed?.confirm)})` });

            const backup = await getComponent<BackupComponent>('backup');
            try {
                await backup.restore(data);
            } catch (e) {
                // Server-side restore() calls runtime.kill() then schedules a restart, so the
                // RPC connection drops before the call resolves. Treat *that* disconnect as
                // success — but real failures (corrupt ZIP rejected by the restore validator,
                // permission errors, etc.) must propagate so we don't silently report a
                // successful restore that never happened. The buffer is gone after this returns;
                // a retry requires re-uploading the same base64.
                if (!isExpectedDisconnectError(e)) throw e;
            }
            return text({ restored: true, bytes: data.length, sha256 });
        } catch (e: any) {
            return { isError: true, content: [{ type: 'text' as const, text: `error: ${e?.message ?? String(e)}` }] };
        }
    };
}
