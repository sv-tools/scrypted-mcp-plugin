import net from 'node:net';
import { z } from 'zod';
import { redactSecrets } from '../redact';
import { getComponent, systemManager } from '../scrypted';

// npm package name of this plugin. Used to refuse get_storage / set_storage against any
// device owned by us — that storage holds the OAuth signing key and DCR registrations,
// and exposing it would let any authorized caller forge tokens or hijack registered
// clients. There's no legitimate reason for an MCP tool call to read or write the MCP
// plugin's own storage, so the block is a hard reject rather than a redaction.
const SELF_PLUGIN_ID = 'scrypted-mcp';

function refuseIfOwnPlugin(deviceId: string): void {
    const dev = systemManager.getDeviceById(deviceId) as { pluginId?: string } | undefined;
    if (dev?.pluginId === SELF_PLUGIN_ID) {
        throw new Error(
            "refusing to read/write the scrypted-mcp plugin's own storage; it holds the OAuth signing key and client registrations",
        );
    }
}

interface PluginComponent {
    getPluginInfo(pluginId: string): Promise<any>;
    reload(pluginId: string): Promise<void>;
    kill(pluginId: string): Promise<void>;
    installNpm(pkg: string, version?: string): Promise<string>;
    updatePlugins(): Promise<any>;
    renameDeviceId(id: string, newId: string): Promise<void>;
    setMixins(id: string, mixins: string[]): Promise<void>;
    npmInfo(endpoint: string): Promise<any>;
    getStorage(id: string): Promise<Record<string, string>>;
    setStorage(id: string, storage: Record<string, string>): Promise<void>;
    getIdForNativeId(pluginId: string, nativeId: string | undefined): Promise<string | undefined>;
    disconnectClients(pluginId: string): Promise<void>;
    clearConsole(id: string): Promise<void>;
    // Added in Scrypted server 0.148 (unreleased as of 0.147.0). Older servers only expose the
    // console through getRemoteServicePort(pluginId, 'console').
    readConsole?(id: string): Promise<string>;
    getRemoteServicePort(pluginId: string, name: string, ...args: unknown[]): Promise<[number, string | undefined]>;
}

export const listPluginsInput = z.object({});

export async function listPlugins() {
    const state = systemManager.getSystemState();
    // Every device carries its owning plugin's `pluginId`, while only the plugin's root
    // controller device has no `nativeId`. Surface both ids and the human-readable name so
    // the LLM can pick the right one for follow-ups.
    const plugins: Array<{ id: string; pluginId: string; name: string; type: string }> = [];
    for (const id of Object.keys(state)) {
        const dev = state[id];
        const pluginId = dev?.pluginId?.value;
        const nativeId = dev?.nativeId?.value;
        const name = dev?.name?.value;
        const type = dev?.type?.value;
        if (pluginId && name && !nativeId) plugins.push({ id, pluginId, name, type: type ?? '' });
    }
    plugins.sort((a, b) => a.name.localeCompare(b.name));
    return { count: plugins.length, plugins };
}

export const getPluginInfoInput = z.object({
    pluginId: z.string().describe('npm package id — the `pluginId` field from list_plugins, e.g. "scrypted-kasa".'),
});

export async function getPluginInfo(args: z.infer<typeof getPluginInfoInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    const info = await plugins.getPluginInfo(args.pluginId);
    return info ?? { error: 'plugin not found' };
}

export const reloadPluginInput = z.object({
    pluginId: z
        .string()
        .describe('npm package id to reload — the `pluginId` field from list_plugins, e.g. "scrypted-kasa".'),
});

export async function reloadPlugin(args: z.infer<typeof reloadPluginInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    await plugins.reload(args.pluginId);
    return { reloaded: args.pluginId };
}

export const killPluginInput = z.object({
    pluginId: z
        .string()
        .describe('npm package id to kill — the `pluginId` field from list_plugins, e.g. "scrypted-kasa".'),
});

export async function killPlugin(args: z.infer<typeof killPluginInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    await plugins.kill(args.pluginId);
    return { killed: args.pluginId };
}

export const installPluginInput = z.object({
    npmPackage: z.string().describe('npm package id, e.g. "scrypted-kasa".'),
    version: z.string().optional().describe('Version specifier; omit for latest.'),
});

export async function installPlugin(args: z.infer<typeof installPluginInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    const id = await plugins.installNpm(args.npmPackage, args.version);
    return { pluginDeviceId: id };
}

export const updatePluginsInput = z.object({});

export async function updatePlugins() {
    const plugins = await getComponent<PluginComponent>('plugins');
    // updatePlugins resolves void on the Scrypted side, so return a confirmation object —
    // a bare undefined would JSON.stringify to undefined and fail the MCP content schema.
    const result = await plugins.updatePlugins();
    return result ?? { updated: true };
}

export const renameDeviceIdInput = z.object({
    id: z.string().describe('Current Scrypted device id (the `id` field from list_devices or list_plugins).'),
    newId: z.string().describe('New device id. Must not collide with an existing device.'),
});

export async function renameDeviceId(args: z.infer<typeof renameDeviceIdInput>) {
    // Server-side this kills the owning plugin host, rewrites references in the datastore,
    // then lets it auto-restart. Expect a brief offline window for the plugin.
    const plugins = await getComponent<PluginComponent>('plugins');
    await plugins.renameDeviceId(args.id, args.newId);
    return { renamed: { from: args.id, to: args.newId } };
}

export const setMixinsInput = z.object({
    id: z
        .string()
        .describe('Scrypted device id whose mixins to replace (the `id` field from list_devices or list_plugins).'),
    mixins: z
        .array(z.string())
        .describe(
            'Full replacement list of mixin device ids. REPLACES the existing list — to add or remove a single mixin, first call get_device on `id` to read the current `mixins` array, then pass the modified array here.',
        ),
});

export async function setMixins(args: z.infer<typeof setMixinsInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    await plugins.setMixins(args.id, args.mixins);
    return { id: args.id, mixins: args.mixins };
}

export const npmInfoInput = z.object({
    endpoint: z
        .string()
        .describe(
            'Path appended to https://registry.npmjs.org/. Pass a package name like "scrypted-kasa" for full package metadata (versions, dist-tags, deprecation), or "-/v1/search?text=keywords:scrypted-plugin" to discover available Scrypted plugins via npm search.',
        ),
});

export async function npmInfo(args: z.infer<typeof npmInfoInput>) {
    // Server-side this is a passthrough to https://registry.npmjs.org/${endpoint}, so we
    // don't need to filter or validate — npm responds with whatever the endpoint expects.
    const plugins = await getComponent<PluginComponent>('plugins');
    return plugins.npmInfo(args.endpoint);
}

export const getStorageInput = z.object({
    id: z
        .string()
        .describe(
            'Scrypted device id whose persistent storage to read (the `id` field from list_devices or list_plugins).',
        ),
});

export async function getStorage(args: z.infer<typeof getStorageInput>) {
    refuseIfOwnPlugin(args.id);
    const plugins = await getComponent<PluginComponent>('plugins');
    const storage = await plugins.getStorage(args.id);
    return { id: args.id, storage: storage ?? {} };
}

export const setStorageInput = z.object({
    id: z
        .string()
        .describe(
            'Scrypted device id whose persistent storage to overwrite (the `id` field from list_devices or list_plugins).',
        ),
    storage: z
        .record(z.string(), z.string())
        .describe(
            "Replacement storage map (keys and values are strings). REPLACES the device's entire storage — read get_storage first if you only want to change one key.",
        ),
});

export async function setStorage(args: z.infer<typeof setStorageInput>) {
    refuseIfOwnPlugin(args.id);
    const plugins = await getComponent<PluginComponent>('plugins');
    await plugins.setStorage(args.id, args.storage);
    return { id: args.id, storage: args.storage };
}

export const getIdForNativeIdInput = z.object({
    pluginId: z
        .string()
        .describe(
            'npm package id of the owning plugin — the `pluginId` field from list_plugins, e.g. "scrypted-kasa".',
        ),
    nativeId: z
        .string()
        .optional()
        .describe(
            "The plugin's internal native id for the device (often visible in logs). Omit for the plugin's root device.",
        ),
});

export async function getIdForNativeId(args: z.infer<typeof getIdForNativeIdInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    const id = await plugins.getIdForNativeId(args.pluginId, args.nativeId);
    return { id: id ?? null };
}

export const disconnectClientsInput = z.object({
    pluginId: z
        .string()
        .describe('npm package id whose websocket clients to disconnect — the `pluginId` field from list_plugins.'),
});

export async function disconnectClients(args: z.infer<typeof disconnectClientsInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    await plugins.disconnectClients(args.pluginId);
    return { disconnected: args.pluginId };
}

export const clearConsoleInput = z.object({
    id: z
        .string()
        .describe(
            'Scrypted device id whose console buffer to clear (the `id` field from list_devices or list_plugins).',
        ),
});

export async function clearConsole(args: z.infer<typeof clearConsoleInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    await plugins.clearConsole(args.id);
    return { cleared: args.id };
}

export const readConsoleInput = z.object({
    id: z
        .string()
        .describe('Scrypted device id whose console to read (the `id` field from list_devices or list_plugins).'),
    maxChars: z
        .number()
        .int()
        .positive()
        .max(1_000_000)
        .optional()
        .describe('Return at most this many characters from the end of the console. Default 50000.'),
});

// eslint-disable-next-line no-control-regex
const ANSI_ESCAPE = /\x1b\[[0-9;]*[A-Za-z]/g;

const PORT_READ_IDLE_MS = 250;
const PORT_READ_MAX_MS = 5000;
const PORT_READ_MAX_BYTES = 8 * 1024 * 1024;

// The console read port sends the device's buffered output oldest-first as soon as it receives
// the device's nativeId, then keeps streaming new lines. Maintain a rolling tail buffer sized
// to a safe multiple of `maxChars` so large backlogs keep the newest output (rather than
// capping at the oldest bytes) and stop once output goes quiet or PORT_READ_MAX_MS elapses.
function readConsoleViaPort(
    port: number,
    host: string,
    nativeId: string | undefined,
    maxChars: number,
): Promise<{ text: string; dropped: boolean }> {
    const tailMaxBytes = Math.min(PORT_READ_MAX_BYTES, Math.max(64 * 1024, maxChars * 4));
    return new Promise((resolve, reject) => {
        let chunks: Buffer[] = [];
        let head = 0;
        let bytes = 0;
        let dropped = false;
        let settled = false;
        let idle: NodeJS.Timeout | undefined;
        const socket = net.connect({ port, host });
        const finish = () => {
            if (settled) return;
            settled = true;
            clearTimeout(idle);
            clearTimeout(cap);
            socket.destroy();
            let buf = Buffer.concat(head > 0 ? chunks.slice(head) : chunks);
            if (buf.length > tailMaxBytes) {
                buf = buf.subarray(buf.length - tailMaxBytes);
                dropped = true;
            }
            if (dropped) {
                // Skip any partial leading UTF-8 continuation bytes after slicing the front.
                let start = 0;
                while (start < buf.length && (buf[start] & 0xc0) === 0x80) start++;
                if (start > 0) buf = buf.subarray(start);
            }
            resolve({ text: buf.toString('utf8'), dropped });
        };
        const cap = setTimeout(finish, PORT_READ_MAX_MS);
        socket.on('connect', () => {
            // The server reads the first chunk as the filter; "undefined" selects the plugin console.
            socket.write(`${nativeId}\n`);
            idle = setTimeout(finish, PORT_READ_IDLE_MS * 4);
        });
        socket.on('data', (data: Buffer) => {
            if (data.length >= tailMaxBytes) {
                chunks = [data.subarray(data.length - tailMaxBytes)];
                head = 0;
                bytes = chunks[0].length;
                dropped = true;
            } else {
                chunks.push(data);
                bytes += data.length;
                while (head < chunks.length && bytes - chunks[head].length >= tailMaxBytes) {
                    bytes -= chunks[head].length;
                    chunks[head] = Buffer.alloc(0);
                    head++;
                    dropped = true;
                }
                if (head > 64 && head * 2 >= chunks.length) {
                    chunks = chunks.slice(head);
                    head = 0;
                }
            }
            clearTimeout(idle);
            idle = setTimeout(finish, PORT_READ_IDLE_MS);
        });
        socket.on('end', finish);
        socket.on('close', finish);
        socket.on('error', e => {
            if (settled) return;
            settled = true;
            clearTimeout(idle);
            clearTimeout(cap);
            reject(e);
        });
    });
}

export async function readConsole(args: z.infer<typeof readConsoleInput>) {
    const plugins = await getComponent<PluginComponent>('plugins');
    const max = args.maxChars ?? 50_000;
    let text: string | undefined;
    let dropped = false;
    try {
        text = await plugins.readConsole?.(args.id);
    } catch {}
    if (text === undefined) {
        const dev = systemManager.getDeviceById(args.id) as { pluginId?: string; nativeId?: string } | undefined;
        if (!dev?.pluginId) throw new Error(`device ${args.id} not found`);
        const [port, host] = await plugins.getRemoteServicePort(dev.pluginId, 'console');
        const res = await readConsoleViaPort(port, host || '127.0.0.1', dev.nativeId, max);
        text = res.text;
        dropped = res.dropped;
    }
    // Bound ANSI stripping to a tail window when `text` is much larger than `max` so we don't
    // regex-scan megabytes of discarded console history. Fall back to the full string only if
    // ANSI escapes were dense enough that the window yielded <= `max` clean chars.
    const ansiWindow = Math.max(max * 4, max + 64 * 1024);
    let stripped: string;
    let windowed = false;
    if (text.length > ansiWindow) {
        const candidate = text.slice(text.length - ansiWindow).replace(ANSI_ESCAPE, '');
        if (candidate.length > max) {
            stripped = candidate;
            windowed = true;
        } else {
            stripped = text.replace(ANSI_ESCAPE, '');
        }
    } else {
        stripped = text.replace(ANSI_ESCAPE, '');
    }
    const truncated = dropped || windowed || stripped.length > max;
    if (stripped.length <= max) return { id: args.id, truncated, console: redactSecrets(stripped) };
    // Redact from the start of the line the cut falls in, then take the tail. Cutting first could
    // separate a secret from the keyword that identifies it; redaction is linear, so even one
    // very long line is cheap.
    const lineStart = stripped.lastIndexOf('\n', stripped.length - max) + 1;
    return { id: args.id, truncated, console: redactSecrets(stripped.slice(lineStart)).slice(-max) };
}
