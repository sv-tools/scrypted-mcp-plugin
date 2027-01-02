import { randomBytes } from 'node:crypto';
import {
    McpServer,
    ResourceTemplate,
    WebStandardStreamableHTTPServerTransport,
    createMcpHandler,
    createRequestStateCodec,
    isLegacyRequest,
    type AuthInfo as SdkAuthInfo,
    type RequestStateCodec,
} from '@modelcontextprotocol/server';
import sdk, {
    ScryptedDeviceBase,
    ScryptedInterface,
    type HttpRequest,
    type HttpRequestHandler,
    type HttpResponse,
    type Setting,
    type SettingValue,
    type Settings,
} from '@scrypted/sdk';
import { API_TOKEN_NAME_MAX_LEN, apiTokenSummary } from './api-tokens';
import {
    DEVICE_EVENTS_URI_TEMPLATE,
    DEVICE_STATE_URI_TEMPLATE,
    DeviceEventSource,
    EVENT_LOG_SIZE,
    MAX_LISTEN_STREAMS,
    MAX_URIS_PER_STREAM,
    deviceEventsUri,
    deviceStateUri,
    parseDeviceResourceUri,
} from './events';
import { fromWebResponse, sendJson, sendText, toWebRequest } from './http-bridge';
import {
    ACCESS_TOKEN_TTL_MAX_SEC,
    ACCESS_TOKEN_TTL_MIN_SEC,
    DEFAULT_ACCESS_TOKEN_TTL_SEC,
    DEFAULT_REFRESH_TOKEN_TTL_SEC,
    OAuthService,
    REFRESH_TOKEN_TTL_MAX_SEC,
    REFRESH_TOKEN_TTL_MIN_SEC,
} from './oauth';
import {
    clearAlerts,
    clearAlertsInput,
    listAlerts,
    listAlertsInput,
    removeAlert,
    removeAlertInput,
} from './tools/alerts';
import {
    MAX_MAX_RESTORE_MB,
    createBackup,
    createBackupInput,
    makeRestoreBackupHandler,
    restoreBackupInput,
    type RestoreState,
} from './tools/backup';
import { listClusterWorkers, listClusterWorkersInput } from './tools/cluster';
import {
    callDeviceMethod,
    callDeviceMethodInput,
    getDevice,
    getDeviceInput,
    getSnapshot,
    getSnapshotInput,
    listDevices,
    listDevicesInput,
} from './tools/devices';
import { clearLogs, clearLogsInput, getLogs, getLogsInput } from './tools/logs';
import {
    getCors,
    getCorsInput,
    getExternalAddresses,
    getExternalAddressesInput,
    getLocalAddresses,
    getLocalAddressesInput,
    setCors,
    setCorsInput,
    setExternalAddresses,
    setExternalAddressesInput,
    setLocalAddresses,
    setLocalAddressesInput,
} from './tools/network';
import {
    clearConsole,
    clearConsoleInput,
    readConsole,
    readConsoleInput,
    disconnectClients,
    disconnectClientsInput,
    getIdForNativeId,
    getIdForNativeIdInput,
    getPluginInfo,
    getPluginInfoInput,
    getStorage,
    getStorageInput,
    installPlugin,
    installPluginInput,
    killPlugin,
    killPluginInput,
    listPlugins,
    listPluginsInput,
    npmInfo,
    npmInfoInput,
    reloadPlugin,
    reloadPluginInput,
    renameDeviceId,
    renameDeviceIdInput,
    setMixins,
    setMixinsInput,
    setStorage,
    setStorageInput,
    updatePlugins,
    updatePluginsInput,
} from './tools/plugins';
import {
    getDotEnv,
    getDotEnvInput,
    getServerInfo,
    getServerInfoInput,
    restartServer,
    restartServerInput,
    setDotEnv,
    setDotEnvInput,
    updateServer,
    updateServerInput,
} from './tools/server';
import { getPluginStats, getPluginStatsInput } from './tools/stats';
import { addUser, addUserInput, listUsers, listUsersInput, removeUser, removeUserInput } from './tools/users';

// Wrapper around tool handlers. Two responsibilities:
//   1. Catch thrown errors and surface them as structured MCP error responses (`isError: true`).
//   2. For most tools, JSON-stringify the return value so the LLM gets a single text block.
//      Tools that need to return multi-block or binary content (create_backup, get_snapshot,
//      call_device_method) opt out via `{ rawContent: true }` and return the full MCP `content`
//      array themselves.
//
// We dropped the auto-retry-on-transient-disconnect path that the stdio version had: now
// that we run inside the Scrypted process there's no socket between us and the runtime to
// drop, so transient errors don't exist by definition.
function wrap<TArgs, TResult>(handler: (args: TArgs) => Promise<TResult>, opts: { rawContent?: boolean } = {}) {
    return async (args: TArgs) => {
        try {
            const result = await handler(args);
            if (opts.rawContent) return result as any;
            // A void/undefined handler result makes JSON.stringify return the JS value
            // `undefined` (not a string), which yields { text: undefined } and fails the MCP
            // content union schema. Coerce to null so we always emit a valid text block.
            return { content: [{ type: 'text' as const, text: JSON.stringify(result ?? null, null, 2) }] };
        } catch (e: any) {
            return {
                isError: true,
                content: [{ type: 'text' as const, text: `error: ${e?.message ?? String(e)}` }],
            };
        }
    };
}

// Construct a fresh McpServer with the full tool surface. createMcpHandler calls this once
// per request (it's stateless, for both protocol eras), so keep it cheap: registration only,
// no I/O.
//
// `getMaxRestoreBytes` is plumbed through so tools that need access to plugin settings
// (currently just restore_backup) can read the live value without coupling to the plugin
// instance directly.
//
// `subscribe` advertises resources.subscribe and resources.listChanged, which let a
// 2026-07-28 client watch device resources on a subscriptions/listen stream. Off for
// 2025-era clients (they'd use resources/subscribe, which we don't serve) and when the
// events setting is off. `events` backs the device events resource.
function createMcpServer(
    getMaxRestoreBytes: () => number,
    restoreState: RequestStateCodec<RestoreState>,
    opts: { subscribe: boolean; events: DeviceEventSource },
): McpServer {
    const server = new McpServer(
        { name: 'scrypted-mcp', version: '1.6.3' },
        {
            instructions: [
                'This MCP server runs inside a Scrypted plugin and controls the same Scrypted server (https://scrypted.app).',
                'Inspect: list_plugins / get_plugin_info / get_plugin_stats (per-plugin CPU and memory, including child processes like ffmpeg) / get_logs / get_server_info / npm_info.',
                'Devices: list_devices / get_device / get_snapshot (read-only camera snapshot) / call_device_method (any RPC method); resolve nativeIds with get_id_for_native_id.',
                'Plugin lifecycle: reload_plugin (after code changes), install_plugin, update_plugins, kill_plugin, disconnect_clients, read_console, clear_console.',
                'Device config: get_storage / set_storage (KV storage), set_mixins, rename_device_id.',
                'Server admin: restart_server, update_server, get_dotenv / set_dotenv, list_users / add_user / remove_user.',
                'Network: get_local_addresses / set_local_addresses, get_external_addresses / set_external_addresses, get_cors / set_cors.',
                'Alerts and cluster: list_alerts / remove_alert / clear_alerts, clear_logs, list_cluster_workers.',
                'Backup: create_backup returns the ZIP inline as a base64 blob; restore_backup takes a base64 blob input and is destructive (asks the user to confirm before it runs).',
                'Tool annotations are set: prefer readOnly tools freely; destructive tools (set_*, clear_*, remove_*, kill_*, restart/update_server, restore_backup) should be surfaced to the user first.',
                'Logs are retained ~48h; pass `sinceMs` to focus on a recent window.',
                'Resources: scrypted://device/{id}/state (current property values) and scrypted://device/{id}/events (recent events, recorded only while subscribed). When the server advertises resources.subscribe, watch them on subscriptions/listen and re-read on notifications/resources/updated.',
            ].join(' '),
            // restore_backup asks for confirmation with a multi-round-trip input request, and
            // the echoed requestState is the proof the server asked. Verify it before the
            // handler runs. Older clients are served statelessly, where the shim can't carry
            // the round trip, so fail those immediately instead of waiting out its timeout.
            // The tool list is fixed for the life of the process. Without this, registerTool
            // advertises listChanged: true, and every subscriptions/listen holds an SSE stream
            // open through Scrypted's sendStream(), which leaks a cluster connection on
            // Scrypted < 0.148.0 (#89).
            // With it, listen is acknowledged with nothing subscribed and closes at once,
            // unless the client asks for device state resources and events are enabled.
            capabilities: {
                tools: { listChanged: false },
                resources: { subscribe: opts.subscribe, listChanged: opts.subscribe },
            },
            requestState: { verify: restoreState.verify },
            inputRequired: { legacyShim: false },
        },
    );

    server.registerResource(
        'device_state',
        new ResourceTemplate(DEVICE_STATE_URI_TEMPLATE, {
            list: async () => {
                const { devices } = await listDevices({});
                return {
                    resources: devices.map(d => ({
                        uri: deviceStateUri(d.id),
                        name: d.name || d.id,
                        mimeType: 'application/json',
                    })),
                };
            },
        }),
        {
            title: 'Device state',
            description:
                'Current property values of one Scrypted device (same shape as get_device). Subscribe on a subscriptions/listen stream to be told when it changes.',
            mimeType: 'application/json',
        },
        async (uri, variables) => {
            const id = String(variables.id);
            const state = await getDevice({ id });
            return {
                contents: [{ uri: uri.href, mimeType: 'application/json', text: JSON.stringify(state, null, 2) }],
            };
        },
    );

    server.registerResource(
        'device_events',
        new ResourceTemplate(DEVICE_EVENTS_URI_TEMPLATE, {
            list: async () => {
                const { devices } = await listDevices({});
                return {
                    resources: devices.map(d => ({
                        uri: deviceEventsUri(d.id),
                        name: `${d.name || d.id} events`,
                        mimeType: 'application/json',
                    })),
                };
            },
        }),
        {
            title: 'Device events',
            description: `Recent events of one Scrypted device (up to ${EVENT_LOG_SIZE}, oldest first): time, interface, property, data. Recording starts when a subscriptions/listen stream subscribes to this URI and stops when the last one closes; without a subscription the list is empty.`,
            mimeType: 'application/json',
        },
        async (uri, variables) => {
            const id = String(variables.id);
            if (!sdk.systemManager.getSystemState()[id]) throw new Error(`device ${id} not found`);
            const events = opts.events.recentEvents(id);
            const body = events
                ? { id, recording: true, events }
                : {
                      id,
                      recording: false,
                      events: [],
                      note: 'Not recording: subscribe to this URI on subscriptions/listen to start.',
                  };
            return {
                contents: [{ uri: uri.href, mimeType: 'application/json', text: JSON.stringify(body, null, 2) }],
            };
        },
    );

    server.registerTool(
        'list_plugins',
        {
            description:
                'List installed Scrypted plugins. Returns for each: Scrypted device `id`, npm `pluginId` (the id passed to reload_plugin / get_plugin_info / kill_plugin), name, and type.',
            inputSchema: listPluginsInput,
            annotations: {
                title: 'List plugins',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(listPlugins),
    );

    server.registerTool(
        'get_plugin_info',
        {
            description: 'Inspect a plugin: pid, pending RPC calls, object count, etc.',
            inputSchema: getPluginInfoInput,
            annotations: {
                title: 'Get plugin info',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getPluginInfo),
    );

    server.registerTool(
        'get_plugin_stats',
        {
            description:
                'Per-plugin resource usage read from Linux /proc: CPU % sampled over a short window, RSS and peak memory, threads, uptime (a short uptime means a recent restart), and each child process (ffmpeg, python helpers) with its own figures and command line. Also returns container memory/CPU limits and the Scrypted server process itself. Linux hosts only; plugins on remote cluster workers report running: false.',
            inputSchema: getPluginStatsInput,
            annotations: {
                title: 'Get plugin resource usage',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getPluginStats),
    );

    server.registerTool(
        'reload_plugin',
        {
            description: 'Restart a plugin host process (preserves state, picks up code changes).',
            inputSchema: reloadPluginInput,
            annotations: {
                title: 'Reload plugin',
                destructiveHint: false,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(reloadPlugin),
    );

    server.registerTool(
        'kill_plugin',
        {
            description:
                'Kill a plugin host without auto-reload — the plugin stays down until you call reload_plugin or the server restarts. Prefer reload_plugin unless you specifically need it stopped.',
            inputSchema: killPluginInput,
            annotations: {
                title: 'Kill plugin',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(killPlugin),
    );

    server.registerTool(
        'install_plugin',
        {
            description: 'Install (or upgrade) a plugin from npm. Returns the plugin device id.',
            inputSchema: installPluginInput,
            annotations: {
                title: 'Install plugin',
                destructiveHint: false,
                idempotentHint: false,
                readOnlyHint: false,
                openWorldHint: true,
            },
        },
        wrap(installPlugin),
    );

    server.registerTool(
        'update_plugins',
        {
            description: 'Check all installed plugins against npm and upgrade any that are outdated.',
            inputSchema: updatePluginsInput,
            annotations: {
                title: 'Update plugins',
                destructiveHint: false,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: true,
            },
        },
        wrap(updatePlugins),
    );

    server.registerTool(
        'npm_info',
        {
            description:
                'Query npmjs.org via the Scrypted server. Pass a package name (e.g. "scrypted-kasa") for full metadata, or "-/v1/search?text=keywords:scrypted-plugin" to discover available Scrypted plugins. Returns the raw npm registry response.',
            inputSchema: npmInfoInput,
            annotations: {
                title: 'Query npm registry',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: true,
            },
        },
        wrap(npmInfo),
    );

    server.registerTool(
        'rename_device_id',
        {
            description:
                'Rename a Scrypted device id. Briefly kills the owning plugin host while it rewrites references — expect a short offline window.',
            inputSchema: renameDeviceIdInput,
            annotations: {
                title: 'Rename device id',
                destructiveHint: true,
                idempotentHint: false,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(renameDeviceId),
    );

    server.registerTool(
        'set_mixins',
        {
            description:
                "Replace the list of mixins on a device. The provided array fully replaces the device's current mixins — read get_device first if you only want to add or remove one. Mixin ids are device ids of plugins like prebuffer, snapshot, REST, etc.",
            inputSchema: setMixinsInput,
            annotations: {
                title: 'Set device mixins',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(setMixins),
    );

    server.registerTool(
        'get_storage',
        {
            description: "Read a plugin device's persistent KV storage (string keys, string values).",
            inputSchema: getStorageInput,
            annotations: {
                title: 'Get device storage',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getStorage),
    );

    server.registerTool(
        'set_storage',
        {
            description:
                "Replace a plugin device's persistent KV storage. The provided map fully replaces existing storage — read get_storage first if you only want to change one key.",
            inputSchema: setStorageInput,
            annotations: {
                title: 'Set device storage',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(setStorage),
    );

    server.registerTool(
        'get_id_for_native_id',
        {
            description:
                "Reverse-lookup a Scrypted device id from a plugin's internal nativeId. Useful when reading logs that reference nativeIds. Returns { id: null } if no match.",
            inputSchema: getIdForNativeIdInput,
            annotations: {
                title: 'Resolve nativeId to device id',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getIdForNativeId),
    );

    server.registerTool(
        'disconnect_clients',
        {
            description: 'Disconnect all websocket clients of a plugin (forces reconnection).',
            inputSchema: disconnectClientsInput,
            annotations: {
                title: 'Disconnect plugin clients',
                destructiveHint: false,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(disconnectClients),
    );

    server.registerTool(
        'read_console',
        {
            description:
                "Read a device's console (the same output as its Console tab in the Scrypted UI), newest at the end. Includes output from the device's mixins, e.g. HomeKit. Credentials in URLs, auth headers and token/password values are redacted. Use maxChars to limit the tail.",
            inputSchema: readConsoleInput,
            annotations: {
                title: 'Read device console',
                readOnlyHint: true,
                openWorldHint: false,
            },
        },
        wrap(readConsole),
    );

    server.registerTool(
        'clear_console',
        {
            description: "Clear a plugin device's console buffer. Useful for setting up a clean repro window.",
            inputSchema: clearConsoleInput,
            annotations: {
                title: 'Clear device console',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(clearConsole),
    );

    server.registerTool(
        'get_logs',
        {
            description:
                'Fetch retained server-side logs (newest first). Filter by component (substring match), level, sinceMs. Results are capped (`truncated: true` when more matched) — narrow the filters or raise `limit` to see the rest.',
            inputSchema: getLogsInput,
            annotations: {
                title: 'Get logs',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getLogs),
    );

    server.registerTool(
        'clear_logs',
        {
            description: 'Clear the server-side log buffer. Returns { cleared: true } on success.',
            inputSchema: clearLogsInput,
            annotations: {
                title: 'Clear logs',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(clearLogs),
    );

    server.registerTool(
        'list_alerts',
        {
            description:
                'List Scrypted alerts (newest first). Alerts are persisted notices like plugin crashes or warnings. Results are capped (`truncated: true` when more matched) — raise `limit` to see the rest.',
            inputSchema: listAlertsInput,
            annotations: {
                title: 'List alerts',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(listAlerts),
    );

    server.registerTool(
        'remove_alert',
        {
            description: 'Remove a single alert by id (use the `id` field from list_alerts).',
            inputSchema: removeAlertInput,
            annotations: {
                title: 'Remove alert',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(removeAlert),
    );

    server.registerTool(
        'clear_alerts',
        {
            description: 'Remove all alerts. Returns { cleared: true } on success.',
            inputSchema: clearAlertsInput,
            annotations: {
                title: 'Clear alerts',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(clearAlerts),
    );

    server.registerTool(
        'list_devices',
        {
            description: 'List devices on the Scrypted server. Filter by interface, type, or name substring.',
            inputSchema: listDevicesInput,
            annotations: {
                title: 'List devices',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(listDevices),
    );

    server.registerTool(
        'get_device',
        {
            description:
                'Get a snapshot of every state property on a device. Returns the full state map, which can be large for cameras; the `interfaces` array tells you which methods call_device_method can invoke.',
            inputSchema: getDeviceInput,
            annotations: {
                title: 'Get device',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getDevice),
    );

    server.registerTool(
        'get_snapshot',
        {
            description:
                'Capture a still snapshot from a Camera device and return it as an image (plus a JSON summary with device id, name, mimeType, and byte size). Prefer this over calling takePicture via call_device_method: it is read-only and supports optional width/height resizing.',
            inputSchema: getSnapshotInput,
            annotations: {
                title: 'Get camera snapshot',
                readOnlyHint: true,
                destructiveHint: false,
                openWorldHint: false,
            },
        },
        wrap(getSnapshot, { rawContent: true }),
    );

    server.registerTool(
        'call_device_method',
        {
            description:
                "Invoke a method on a device (e.g. turnOn, setBrightness, getSettings). The available methods follow from the device's `interfaces` — call get_device first if unsure. May read or mutate depending on the method. Returns the JSON-serialized result; image MediaObjects (e.g. takePicture, getVideoClipThumbnail) are converted and returned as MCP image content, and non-image MediaObjects return `{ mediaObject: true, mimeType, ... }`. For read-only camera snapshots, prefer get_snapshot.",
            inputSchema: callDeviceMethodInput,
            annotations: {
                title: 'Call device method',
            },
        },
        wrap(callDeviceMethod, { rawContent: true }),
    );

    server.registerTool(
        'get_server_info',
        {
            description: 'Get Scrypted server version and SCRYPTED_* environment variables.',
            inputSchema: getServerInfoInput,
            annotations: {
                title: 'Get server info',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getServerInfo),
    );

    server.registerTool(
        'restart_server',
        {
            description: 'Restart the Scrypted server. The current MCP connection will drop and need to reconnect.',
            inputSchema: restartServerInput,
            annotations: {
                title: 'Restart server',
                destructiveHint: true,
                idempotentHint: false,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(restartServer),
    );

    server.registerTool(
        'update_server',
        {
            description:
                'Trigger a Scrypted server update. Honors SCRYPTED_WEBHOOK_UPDATE if set, otherwise writes .update and restarts. Returns immediately; the server restarts asynchronously and the MCP connection will drop, like restart_server.',
            inputSchema: updateServerInput,
            annotations: {
                title: 'Update server',
                destructiveHint: true,
                idempotentHint: false,
                readOnlyHint: false,
                openWorldHint: true,
            },
        },
        wrap(updateServer),
    );

    server.registerTool(
        'get_dotenv',
        {
            description:
                'Read the contents of the Scrypted .env file. Returns empty content if the file does not exist.',
            inputSchema: getDotEnvInput,
            annotations: {
                title: 'Get .env',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getDotEnv),
    );

    server.registerTool(
        'set_dotenv',
        {
            description:
                'Overwrite the Scrypted .env file. The provided content is written verbatim — include all keys you want to keep.',
            inputSchema: setDotEnvInput,
            annotations: {
                title: 'Set .env',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(setDotEnv),
    );

    server.registerTool(
        'list_users',
        {
            description: 'List Scrypted user accounts (username + admin flag).',
            inputSchema: listUsersInput,
            annotations: {
                title: 'List users',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(listUsers),
    );

    server.registerTool(
        'add_user',
        {
            description: 'Create a new Scrypted user. Omit aclId to create an admin.',
            inputSchema: addUserInput,
            annotations: {
                title: 'Add user',
                destructiveHint: false,
                idempotentHint: false,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(addUser),
    );

    server.registerTool(
        'remove_user',
        {
            description: 'Delete a Scrypted user by username.',
            inputSchema: removeUserInput,
            annotations: {
                title: 'Remove user',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(removeUser),
    );

    server.registerTool(
        'get_local_addresses',
        {
            description: 'Get the configured local addresses / interface names that Scrypted advertises.',
            inputSchema: getLocalAddressesInput,
            annotations: {
                title: 'Get local addresses',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getLocalAddresses),
    );

    server.registerTool(
        'set_local_addresses',
        {
            description: 'Replace the configured local addresses. Pass interface names ("en0") or IPs.',
            inputSchema: setLocalAddressesInput,
            annotations: {
                title: 'Set local addresses',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(setLocalAddresses),
    );

    server.registerTool(
        'get_external_addresses',
        {
            description: 'Get the configured external (publicly reachable) addresses for a plugin endpoint.',
            inputSchema: getExternalAddressesInput,
            annotations: {
                title: 'Get external addresses',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getExternalAddresses),
    );

    server.registerTool(
        'set_external_addresses',
        {
            description: 'Replace the configured external addresses for a plugin endpoint.',
            inputSchema: setExternalAddressesInput,
            annotations: {
                title: 'Set external addresses',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(setExternalAddresses),
    );

    server.registerTool(
        'get_cors',
        {
            description: 'Get the CORS origin allowlist for a plugin endpoint.',
            inputSchema: getCorsInput,
            annotations: {
                title: 'Get CORS allowlist',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(getCors),
    );

    server.registerTool(
        'set_cors',
        {
            description: 'Replace the CORS origin allowlist for a plugin endpoint.',
            inputSchema: setCorsInput,
            annotations: {
                title: 'Set CORS allowlist',
                destructiveHint: true,
                idempotentHint: true,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        wrap(setCors),
    );

    server.registerTool(
        'list_cluster_workers',
        {
            description: 'List registered Scrypted cluster worker nodes (id, name, labels, mode, address, fork count).',
            inputSchema: listClusterWorkersInput,
            annotations: {
                title: 'List cluster workers',
                readOnlyHint: true,
                idempotentHint: true,
                openWorldHint: false,
            },
        },
        wrap(listClusterWorkers),
    );

    server.registerTool(
        'create_backup',
        {
            description:
                'Snapshot the Scrypted database. Returns the ZIP inline as a base64-encoded resource (plus a JSON summary with byte count + sha256) for the agent to save locally. Nothing is written to the Scrypted host filesystem.',
            inputSchema: createBackupInput,
            annotations: {
                title: 'Create Scrypted backup',
                destructiveHint: false,
                idempotentHint: false,
                readOnlyHint: true,
                openWorldHint: false,
            },
        },
        // rawContent: createBackup returns a multi-block MCP content array (text summary +
        // base64 resource), not a JSON-serializable result. The wrapper would otherwise
        // wrap that whole structure in another text block.
        wrap(createBackup, { rawContent: true }),
    );

    server.registerTool(
        'restore_backup',
        {
            description: [
                'Restore the Scrypted database from a base64-encoded backup ZIP. DESTRUCTIVE: kills the server, wipes the existing database',
                'and installed plugin files, extracts the backup, then restarts. Plugins reinstall from npm on first boot.',
                'Three gates: (1) the `confirm` argument must equal "RESTORE FROM BACKUP" verbatim, (2) the MCP client must',
                'support elicitation and the user must accept the confirmation it is asked to show, (3) the agent must surface',
                'the size and impact to the user before invoking. The MCP connection will drop on success.',
            ].join(' '),
            inputSchema: restoreBackupInput,
            annotations: {
                title: 'Restore Scrypted backup',
                destructiveHint: true,
                idempotentHint: false,
                readOnlyHint: false,
                openWorldHint: false,
            },
        },
        makeRestoreBackupHandler(restoreState, getMaxRestoreBytes),
    );

    return server;
}

// Plugin entrypoint. One process-wide instance, registered as the @scrypted/mcp plugin's
// HttpRequestHandler. Owns:
//   - the OAuth AS state (signing key, DCR registrations) — persisted in plugin storage
//   - the MCP handler (stateless: a fresh McpServer per request, no session map)
//   - inbound request dispatch to the right handler
// Plugin settings. Persisted in plugin storage (so they survive reloads) under the keys
// declared here; surfaced via getSettings() / putSetting() in the Scrypted UI.
const STORAGE_KEY_DCR_MAX_CLIENTS = 'settings.dcr_max_clients';
const STORAGE_KEY_ACCESS_TOKEN_TTL_SEC = 'settings.access_token_ttl_sec';
const STORAGE_KEY_REFRESH_TOKEN_TTL_SEC = 'settings.refresh_token_ttl_sec';
const STORAGE_KEY_MAX_RESTORE_MB = 'settings.max_restore_mb';
const STORAGE_KEY_EVENTS_ENABLED = 'settings.events_enabled';
// Settings key prefix for the per-token revoke buttons; the suffix is the token id.
const API_TOKEN_REVOKE_KEY_PREFIX = 'api_token_revoke.';
const STORAGE_KEY_REQUEST_STATE_KEY = 'mcp.request_state_key';
// How long a restore_backup confirmation prompt stays answerable.
const RESTORE_CONFIRM_TTL_SEC = 300;
const DEFAULT_DCR_MAX_CLIENTS = 100;
const DEFAULT_MAX_RESTORE_MB = MAX_MAX_RESTORE_MB;
const MIN_MAX_RESTORE_MB = 1;
// A freshly created API token's plaintext is shown exactly once: the first getSettings()
// after creation returns it and drops it from memory. If the operator misses it, they create
// another token (cheap) and revoke the unused one. The TTL only bounds how long the plaintext
// sits in memory when Settings is never reopened after creation.
const NEW_API_TOKEN_DISPLAY_MS = 5 * 60 * 1000;

// Reads a positive-integer setting from plugin storage. Returns the default when the value
// is missing, malformed, or out of range — settings should never be able to brick the
// plugin no matter what the operator typed in.
function readIntegerSetting(
    storage: Pick<Storage, 'getItem'>,
    key: string,
    def: number,
    min: number,
    max: number,
): number {
    const raw = storage.getItem(key);
    if (!raw) return def;
    const n = Number.parseInt(raw, 10);
    if (!Number.isFinite(n) || n < min || n > max) return def;
    return n;
}

class ScryptedMcpPlugin extends ScryptedDeviceBase implements HttpRequestHandler, Settings {
    private oauth: OAuthService;
    private newApiToken?: { token: string; name: string; expiresAt: number };
    private restoreState!: RequestStateCodec<RestoreState>;
    private mcp!: ReturnType<typeof createMcpHandler>;
    private makeServer!: (subscribe: boolean) => McpServer;
    private events: DeviceEventSource;

    constructor(nativeId?: string) {
        super(nativeId);
        this.oauth = new OAuthService({
            storage: this.storage,
            console: this.console,
            getMaxClients: () => this.getDcrMaxClients(),
            getAccessTokenTtlSec: () => this.getAccessTokenTtlSec(),
            getRefreshTokenTtlSec: () => this.getRefreshTokenTtlSec(),
        });
        this.console.log('[scrypted-mcp] ready. MCP endpoint: <scrypted-host>/endpoint/<package-name>/public/mcp');
        this.console.log(
            '[scrypted-mcp] OAuth metadata at the same /public/.well-known/oauth-protected-resource path.',
        );
        this.events = new DeviceEventSource(() => this.mcp.notify, this.console);
        this.buildMcpHandler();
    }

    // Both protocol eras are served statelessly from the same server factory: 2026-07-28
    // requests through createMcpHandler, 2025-era requests through serveLegacy() below.
    // Rebuilt when the requestState key rotates (revoke_all), so outstanding confirmations
    // stop verifying.
    private buildMcpHandler(): void {
        this.restoreState = createRequestStateCodec<RestoreState>({
            key: this.getRequestStateKey(),
            ttlSeconds: RESTORE_CONFIRM_TTL_SEC,
            // Bind to the method and the OAuth client, so a confirmation minted for one caller
            // can't be replayed by another.
            bind: ctx => `${ctx.mcpReq.method}\0${ctx.http?.authInfo?.clientId ?? ''}`,
        });
        this.makeServer = subscribe =>
            createMcpServer(() => this.getMaxRestoreBytes(), this.restoreState, { subscribe, events: this.events });
        this.mcp = createMcpHandler(() => this.makeServer(this.getEventsEnabled()), {
            legacy: 'reject',
            maxSubscriptions: MAX_LISTEN_STREAMS,
            onerror: e => this.console.error('[scrypted-mcp] MCP handler error:', e),
        });
    }

    // HMAC key for restore_backup's confirmation round trip. Persisted so a plugin reload
    // between the two rounds doesn't invalidate a pending confirmation.
    private getRequestStateKey(): string {
        let key = this.storage.getItem(STORAGE_KEY_REQUEST_STATE_KEY);
        if (!key || key.length < 64) {
            key = randomBytes(32).toString('hex');
            this.storage.setItem(STORAGE_KEY_REQUEST_STATE_KEY, key);
        }
        return key;
    }

    private getDcrMaxClients(): number {
        return readIntegerSetting(
            this.storage,
            STORAGE_KEY_DCR_MAX_CLIENTS,
            DEFAULT_DCR_MAX_CLIENTS,
            1,
            Number.MAX_SAFE_INTEGER,
        );
    }

    private getAccessTokenTtlSec(): number {
        return readIntegerSetting(
            this.storage,
            STORAGE_KEY_ACCESS_TOKEN_TTL_SEC,
            DEFAULT_ACCESS_TOKEN_TTL_SEC,
            ACCESS_TOKEN_TTL_MIN_SEC,
            ACCESS_TOKEN_TTL_MAX_SEC,
        );
    }

    private getRefreshTokenTtlSec(): number {
        return readIntegerSetting(
            this.storage,
            STORAGE_KEY_REFRESH_TOKEN_TTL_SEC,
            DEFAULT_REFRESH_TOKEN_TTL_SEC,
            REFRESH_TOKEN_TTL_MIN_SEC,
            REFRESH_TOKEN_TTL_MAX_SEC,
        );
    }

    private getMaxRestoreMb(): number {
        return readIntegerSetting(
            this.storage,
            STORAGE_KEY_MAX_RESTORE_MB,
            DEFAULT_MAX_RESTORE_MB,
            MIN_MAX_RESTORE_MB,
            MAX_MAX_RESTORE_MB,
        );
    }

    private getMaxRestoreBytes(): number {
        return this.getMaxRestoreMb() * 1024 * 1024;
    }

    private getEventsEnabled(): boolean {
        return this.storage.getItem(STORAGE_KEY_EVENTS_ENABLED) === 'true';
    }

    // Read-only display: build the URL clients should connect to. Wraps the SDK's
    // getLocalEndpoint in a try/catch so a misconfigured local discovery doesn't strand the
    // Settings panel — the field just shows a placeholder if it's not available.
    //
    // Returns both schemes because Scrypted typically listens on both an HTTP and HTTPS port,
    // and the right URL depends on the client: production deployments behind a reverse proxy
    // want HTTPS; local-network clients (and many MCP debugging tools) work better over HTTP.
    private async getMcpEndpointUrl(insecure: boolean): Promise<string> {
        try {
            const base = await sdk.endpointManager.getLocalEndpoint(this.nativeId, { public: true, insecure });
            // getLocalEndpoint returns the public/ root; append our /mcp path.
            return base.endsWith('/') ? `${base}mcp` : `${base}/mcp`;
        } catch (e) {
            this.console.error('[scrypted-mcp] getMcpEndpointUrl(insecure=%s) failed:', insecure, e);
            return '(unavailable — see plugin logs)';
        }
    }

    async getSettings(): Promise<Setting[]> {
        const stats = this.oauth.getStats();
        const [endpointHttps, endpointHttp] = await Promise.all([
            this.getMcpEndpointUrl(false),
            this.getMcpEndpointUrl(true),
        ]);
        return [
            {
                key: 'mcp_endpoint_https',
                title: 'MCP endpoint URL (HTTPS)',
                description:
                    'The HTTPS URL to configure in your MCP client. Use this for production / remote clients. Self-signed certificate by default — paired with a reverse proxy in most deployments.',
                type: 'string',
                group: 'Endpoint',
                readonly: true,
                value: endpointHttps,
            },
            {
                key: 'mcp_endpoint_http',
                title: 'MCP endpoint URL (HTTP)',
                description:
                    'The plain-HTTP URL. Useful for local-network clients and debugging where the self-signed HTTPS cert is awkward. MCP clients refuse OAuth over plain HTTP to non-localhost hosts, so use an API token (below) with this URL. Do not expose to the internet.',
                type: 'string',
                group: 'Endpoint',
                readonly: true,
                value: endpointHttp,
            },
            ...this.getApiTokenSettings(endpointHttp),
            {
                key: 'dcr_max_clients',
                title: 'Maximum DCR client registrations',
                description: [
                    'Cap on persisted Dynamic Client Registration entries.',
                    'When a /register request would push the total above this number,',
                    'the least-recently-used registration is evicted.',
                    'Default: ' + DEFAULT_DCR_MAX_CLIENTS + '.',
                ].join(' '),
                type: 'integer',
                group: 'Configuration',
                value: this.getDcrMaxClients(),
            },
            {
                key: 'access_token_ttl_sec',
                title: 'Access token TTL (seconds)',
                description: [
                    'Lifetime of issued JWT access tokens.',
                    'Shorter values force more frequent refreshes (tighter security);',
                    'longer values reduce auth churn.',
                    `Range ${ACCESS_TOKEN_TTL_MIN_SEC}–${ACCESS_TOKEN_TTL_MAX_SEC}, default ${DEFAULT_ACCESS_TOKEN_TTL_SEC} (1h).`,
                ].join(' '),
                type: 'integer',
                group: 'Configuration',
                range: [ACCESS_TOKEN_TTL_MIN_SEC, ACCESS_TOKEN_TTL_MAX_SEC],
                value: this.getAccessTokenTtlSec(),
            },
            {
                key: 'refresh_token_ttl_sec',
                title: 'Refresh token TTL (seconds)',
                description: [
                    'Lifetime of issued refresh tokens.',
                    'Each refresh rotates the token (single-use), so this is the upper bound on how long a stolen RT remains valid before re-auth is forced.',
                    `Range ${REFRESH_TOKEN_TTL_MIN_SEC}–${REFRESH_TOKEN_TTL_MAX_SEC}, default ${DEFAULT_REFRESH_TOKEN_TTL_SEC} (30d).`,
                ].join(' '),
                type: 'integer',
                group: 'Configuration',
                range: [REFRESH_TOKEN_TTL_MIN_SEC, REFRESH_TOKEN_TTL_MAX_SEC],
                value: this.getRefreshTokenTtlSec(),
            },
            {
                key: 'max_restore_mb',
                title: 'Max restore size (MB)',
                description: [
                    'Maximum decoded backup size that restore_backup will accept.',
                    'Bump this if your Scrypted database exceeds the default;',
                    `range ${MIN_MAX_RESTORE_MB}–${MAX_MAX_RESTORE_MB} MB, default ${DEFAULT_MAX_RESTORE_MB} MB.`,
                ].join(' '),
                type: 'integer',
                group: 'Configuration',
                range: [MIN_MAX_RESTORE_MB, MAX_MAX_RESTORE_MB],
                value: this.getMaxRestoreMb(),
            },
            {
                key: 'events_enabled',
                title: 'Device subscriptions',
                description: [
                    'Let 2026-07-28 clients subscribe to scrypted://device/{id}/state and /events resources and be notified when a device changes.',
                    'Events are recorded only for devices someone is subscribed to. Turning this off closes open streams.',
                    `At most ${MAX_LISTEN_STREAMS} streams at once; on Scrypted older than 0.148.0 each closed stream leaks a connection.`,
                ].join(' '),
                type: 'boolean',
                group: 'Events',
                value: this.getEventsEnabled(),
            },
            {
                key: 'registered_clients',
                title: 'Registered DCR clients',
                description: 'Persisted client registrations in plugin storage.',
                type: 'integer',
                group: 'Status',
                readonly: true,
                value: stats.clients,
            },
            {
                key: 'active_refresh_tokens',
                title: 'Persisted refresh tokens',
                description: 'Refresh tokens currently in plugin storage (lifetime set by Refresh token TTL above).',
                type: 'integer',
                group: 'Status',
                readonly: true,
                value: stats.refreshTokens,
            },
            {
                key: 'revoke_all',
                title: 'Revoke all tokens & disconnect clients',
                description: [
                    'DESTRUCTIVE. Drops every refresh token, deletes every DCR registration,',
                    'revokes every API token, rotates the JWT signing key (existing access tokens',
                    'stop verifying), and invalidates pending restore confirmations. Every client',
                    'will need to re-register and re-authenticate.',
                ].join(' '),
                type: 'button',
                group: 'Status',
            },
        ];
    }

    async putSetting(key: string, value: SettingValue): Promise<void> {
        if (key === 'dcr_max_clients') {
            this.writeIntegerSetting(key, value, STORAGE_KEY_DCR_MAX_CLIENTS, 1, Number.MAX_SAFE_INTEGER);
        } else if (key === 'access_token_ttl_sec') {
            this.writeIntegerSetting(
                key,
                value,
                STORAGE_KEY_ACCESS_TOKEN_TTL_SEC,
                ACCESS_TOKEN_TTL_MIN_SEC,
                ACCESS_TOKEN_TTL_MAX_SEC,
            );
        } else if (key === 'refresh_token_ttl_sec') {
            this.writeIntegerSetting(
                key,
                value,
                STORAGE_KEY_REFRESH_TOKEN_TTL_SEC,
                REFRESH_TOKEN_TTL_MIN_SEC,
                REFRESH_TOKEN_TTL_MAX_SEC,
            );
        } else if (key === 'max_restore_mb') {
            this.writeIntegerSetting(key, value, STORAGE_KEY_MAX_RESTORE_MB, MIN_MAX_RESTORE_MB, MAX_MAX_RESTORE_MB);
        } else if (key === 'events_enabled') {
            const enabled = value === true || value === 'true';
            this.storage.setItem(STORAGE_KEY_EVENTS_ENABLED, String(enabled));
            // Turning it off closes open listen streams; new ones are acknowledged with nothing.
            if (!enabled) this.events.close();
        } else if (key === 'api_token_create') {
            const name = typeof value === 'string' ? value.trim() : '';
            if (!name) return;
            const { token, record } = this.oauth.apiTokens.create(name);
            this.newApiToken = { token, name: record.name, expiresAt: Date.now() + NEW_API_TOKEN_DISPLAY_MS };
        } else if (key.startsWith(API_TOKEN_REVOKE_KEY_PREFIX)) {
            // One button per token. Revoked tokens fail verification on the next request, so
            // clients using them stop working without an explicit close.
            const id = key.slice(API_TOKEN_REVOKE_KEY_PREFIX.length);
            this.oauth.apiTokens.revoke(id);
            // Nothing re-checks the token on an open listen stream, so close its streams here.
            this.events.close(clientId => clientId === `api-token:${id}`);
        } else if (key === 'revoke_all') {
            const counts = await this.oauth.revokeAll();
            this.events.close();
            await this.mcp?.close().catch(() => {});
            this.storage.removeItem(STORAGE_KEY_REQUEST_STATE_KEY);
            this.buildMcpHandler();
            this.newApiToken = undefined;
            this.console.log(
                '[scrypted-mcp] revoke_all: dropped %d clients + %d refresh tokens + %d API tokens, rotated signing and request-state keys',
                counts.clients,
                counts.refreshTokens,
                counts.apiTokens,
            );
        } else if (
            key === 'mcp_endpoint_https' ||
            key === 'mcp_endpoint_http' ||
            key === 'api_token_new' ||
            key === 'api_tokens' ||
            key === 'registered_clients' ||
            key === 'active_refresh_tokens'
        ) {
            // Read-only fields — no-op; the UI may round-trip the value on save.
            return;
        } else {
            throw new Error(`unknown setting: ${key}`);
        }
        // Tell Scrypted the device's settings changed so the UI re-fetches via getSettings().
        // For revoke_all this also surfaces the freshly-zeroed stats.
        await this.onDeviceEvent(ScryptedInterface.Settings, undefined);
    }

    // Settings rows for static API tokens: a name field that creates a token on save, the
    // just-created plaintext (in-memory only, returned once), and one row per existing token
    // with a button that revokes it. (Earlier versions used a single multi-select, which the
    // Scrypted UI lays out as chips on one line; `api_tokens` is still accepted as a no-op.)
    private getApiTokenSettings(endpointHttp: string): Setting[] {
        const settings: Setting[] = [
            {
                key: 'api_token_create',
                title: 'Create API token',
                description: [
                    'Type a name for the client (e.g. "claude-code-laptop") and save to create a token.',
                    'API tokens skip OAuth, so they work over plain HTTP and with self-signed HTTPS,',
                    'where MCP clients refuse to run the OAuth flow. A token grants full admin access to every MCP tool.',
                    `Names are limited to ${API_TOKEN_NAME_MAX_LEN} characters.`,
                ].join(' '),
                placeholder: 'Token name',
                type: 'string',
                group: 'API Tokens',
                value: '',
            },
        ];
        if (this.newApiToken && Date.now() > this.newApiToken.expiresAt) this.newApiToken = undefined;
        if (this.newApiToken) {
            const url = endpointHttp.startsWith('http') ? endpointHttp : '<mcp-endpoint-url>';
            settings.push({
                key: 'api_token_new',
                title: `New token: ${this.newApiToken.name}`,
                description: [
                    'Copy it now: it is shown only this once and never stored. Refreshing the page hides it;',
                    'if you lose it, create a new token and revoke this one.',
                    `Claude Code: claude mcp add --transport http scrypted ${url} --header "Authorization: Bearer ${this.newApiToken.token}"`,
                ].join(' '),
                type: 'string',
                group: 'API Tokens',
                readonly: true,
                value: this.newApiToken.token,
            });
            // One-shot: the next getSettings() (refresh, reopen) no longer has it.
            this.newApiToken = undefined;
        }
        const tokens = this.oauth.apiTokens.list();
        if (tokens.length === 0) {
            settings.push({
                key: 'api_tokens',
                title: 'API tokens',
                description: 'No API tokens yet.',
                type: 'string',
                group: 'API Tokens',
                readonly: true,
                value: 'none',
            });
        }
        for (const record of tokens) {
            settings.push({
                key: API_TOKEN_REVOKE_KEY_PREFIX + record.id,
                title: `Revoke "${record.name}"`,
                description: `${apiTokenSummary(record)} Clients using it stop working immediately.`,
                type: 'button',
                group: 'API Tokens',
            });
        }
        return settings;
    }

    // Validate + persist an integer setting. Centralised so every numeric setting gets the
    // same range check and "must be a positive integer" error message.
    private writeIntegerSetting(key: string, value: SettingValue, storageKey: string, min: number, max: number): void {
        const n = Number(value);
        if (!Number.isFinite(n) || n < min || n > max) {
            throw new Error(`${key} must be an integer between ${min} and ${max}, got ${String(value)}`);
        }
        this.storage.setItem(storageKey, String(Math.floor(n)));
    }

    async onRequest(req: HttpRequest, res: HttpResponse): Promise<void> {
        try {
            // OAuth surface routes itself off the /authorize, /token, /register, .well-known
            // subpaths under this plugin's endpoint. Returns true if it claimed the request.
            if (await this.oauth.handle(req, res)) return;

            // Everything else we recognise lives on the public path under /mcp.
            const local = stripPluginPrefix(req);
            if (local === '/mcp' || local === '/mcp/') {
                await this.handleMcp(req, res);
                return;
            }

            sendText(res, 404, 'Not Found');
        } catch (e: any) {
            this.console.error('onRequest error', e);
            sendText(res, 500, `internal error: ${e?.message ?? String(e)}`);
        }
    }

    private async handleMcp(req: HttpRequest, res: HttpResponse): Promise<void> {
        const authInfo = await this.oauth.verifyBearer(req);
        if (!authInfo) {
            // Return 405 (not 401) on unauthenticated GET so the MCP TS SDK skips the
            // standalone-SSE branch and falls through to POST. The GET-401 path in
            // `client/streamableHttp.js:100` does NOT extract the WWW-Authenticate
            // `resource_metadata` URL — it just calls `auth()` blindly, which then can't
            // discover our metadata (Scrypted plugins don't own the host root, so the
            // SDK's path-aware discovery URLs all 404). The POST-401 path at
            // `streamableHttp.js:323` *does* extract the header, so we route the auth
            // bootstrap through there.
            //
            // Returning 405 on GET costs nothing: the handler below is stateless and answers
            // GET with 405 too, since there is no standalone notification stream to open.
            if ((req.method ?? 'GET').toUpperCase() === 'GET') {
                sendText(res, 405, 'Method Not Allowed');
                return;
            }
            const challenge = this.oauth.challengeFor(req);
            res.send(challenge.body, { code: challenge.status, headers: challenge.headers });
            return;
        }

        // Scrypted parses the body as text — parse it into a JS object BEFORE building the
        // Web Request so we can omit init.body (avoiding Undici duplicating huge POST bodies
        // like restore_backup into an unused Request stream). Empty body is fine for GET/DELETE.
        let parsedBody: unknown = undefined;
        if (req.body && (req.method ?? 'GET').toUpperCase() === 'POST') {
            try {
                parsedBody = JSON.parse(req.body);
            } catch {
                sendJson(res, 400, { error: 'invalid_json' });
                return;
            }
        }

        const listen = this.openListen(parsedBody, authInfo);
        const webReq = toWebRequest(req, { signal: listen?.signal, omitBody: parsedBody !== undefined });

        try {
            if (await isLegacyRequest(webReq, parsedBody)) {
                listen?.done();
                await this.serveLegacy(req, webReq, parsedBody, authInfo, res);
                return;
            }
            // 2026-07-28: each request carries its protocol version and capabilities, and gets a
            // fresh McpServer. Responses are plain JSON unless a tool emits a message first.
            const webRes = await this.mcp.fetch(webReq, {
                parsedBody,
                authInfo,
            });
            await fromWebResponse(webRes, res, listen && { onDone: listen.done, signal: listen.signal });
        } catch (e) {
            listen?.done();
            throw e;
        }
    }

    // A subscriptions/listen request is registered with the event source before the SDK
    // serves it: that's what starts recording for the URIs it watches, and what lets us close
    // the stream later (setting off, token revoked or expired). With events off we don't
    // register it; the SDK acknowledges it with nothing subscribed and closes it.
    private openListen(parsedBody: unknown, authInfo: SdkAuthInfo) {
        const msg = parsedBody as { method?: unknown; params?: any } | undefined;
        if (msg?.method !== 'subscriptions/listen' || !this.getEventsEnabled()) return undefined;
        const requested = msg.params?.notifications?.resourceSubscriptions;
        const uris: string[] = [];
        if (Array.isArray(requested)) {
            const seen = new Set<string>();
            for (const u of requested) {
                if (uris.length >= MAX_URIS_PER_STREAM) break;
                if (typeof u === 'string' && !seen.has(u) && parseDeviceResourceUri(u)) {
                    seen.add(u);
                    uris.push(u);
                }
            }
        }
        return this.events.open(authInfo.clientId, uris, authInfo.expiresAt);
    }

    // 2025-era clients: one stateless server per request, answering with plain JSON rather than
    // an SSE stream. Every SSE response goes out through Scrypted's sendStream(), which leaks one
    // cluster connection per response on Scrypted < 0.148.0 (#89, koush/scrypted#2203).
    // Nothing these clients use needs a mid-request stream; restore_backup's confirmation is
    // only available on 2026-07-28. No sessions, so GET and DELETE have nothing to act on.
    private async serveLegacy(
        req: HttpRequest,
        webReq: Request,
        parsedBody: unknown,
        authInfo: SdkAuthInfo,
        res: HttpResponse,
    ): Promise<void> {
        if ((req.method ?? 'GET').toUpperCase() !== 'POST') {
            sendText(res, 405, 'Method Not Allowed');
            return;
        }
        const transport = new WebStandardStreamableHTTPServerTransport({
            sessionIdGenerator: undefined,
            enableJsonResponse: true,
        });
        const server = this.makeServer(false);
        try {
            await server.connect(transport);
            await fromWebResponse(await transport.handleRequest(webReq, { parsedBody, authInfo }), res);
        } finally {
            await server.close().catch(() => {});
        }
    }
}

function stripPluginPrefix(req: HttpRequest): string {
    const url = new URL(req.url ?? '/', 'http://x');
    const root = req.rootPath ?? '';
    let local = url.pathname;
    if (local.startsWith(root)) local = local.slice(root.length);
    if (!local.startsWith('/')) local = '/' + local;
    return local;
}

export default ScryptedMcpPlugin;
