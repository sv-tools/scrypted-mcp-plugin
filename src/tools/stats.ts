import { readFile, readdir } from 'node:fs/promises';
import os from 'node:os';
import { z } from 'zod';
import { redactSecrets } from '../redact';
import { getComponent, systemManager } from '../scrypted';

interface PluginComponent {
    getPluginInfo(pluginId: string): Promise<{ pid?: number } | undefined>;
}

// USER_HZ. The kernel reports /proc/<pid>/stat times in these ticks, and it has been 100 on
// every mainstream Linux ABI for decades. Node can't call sysconf(_SC_CLK_TCK), and shelling
// out to getconf just to learn "100" isn't worth a dependency on the image having it.
const CLK_TCK = 100;

// Plugin child command lines carry camera URLs (rtsp://user:pass@host/...), so they go through
// the same redaction as consoles, and are clipped so one ffmpeg filter graph can't flood the
// response.
const MAX_COMMAND_CHARS = 300;

// Cap concurrent /proc reads so a host with hundreds of processes doesn't spike open fds.
const PROC_READ_CONCURRENCY = 32;

const PID_DIR_RE = /^\d+$/;
const VM_RSS_RE = /^VmRSS:\s+(\d+)\s+kB/m;
const VM_HWM_RE = /^VmHWM:\s+(\d+)\s+kB/m;

interface ProcSample {
    pid: number;
    ppid: number;
    comm: string;
    ticks: number;
    threads: number;
    startTicks: number;
}

async function runWithConcurrency<T>(
    items: readonly T[],
    concurrency: number,
    fn: (item: T) => Promise<void>,
): Promise<void> {
    let nextIndex = 0;
    const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
        while (nextIndex < items.length) {
            const item = items[nextIndex++];
            await fn(item);
        }
    });
    await Promise.all(workers);
}

// One async read of every /proc/<pid>/stat with bounded concurrency so we never block the
// Node event loop. Processes come and go during the scan, so a vanished pid is skipped rather
// than failing the whole snapshot.
async function readProcTable(): Promise<Map<number, ProcSample>> {
    const table = new Map<number, ProcSample>();
    const entries = (await readdir('/proc')).filter(entry => PID_DIR_RE.test(entry));
    await runWithConcurrency(entries, PROC_READ_CONCURRENCY, async entry => {
        try {
            const raw = await readFile(`/proc/${entry}/stat`, 'utf8');
            // comm is parenthesized and may itself contain spaces or ')', so split after the
            // last ')'. The remainder starts at field 3 (state).
            const close = raw.lastIndexOf(')');
            if (close < 0) return;
            const comm = raw.slice(raw.indexOf('(') + 1, close);
            const f = raw
                .slice(close + 2)
                .trim()
                .split(/\s+/);
            const pid = Number(entry);
            table.set(pid, {
                pid,
                ppid: Number(f[1]),
                comm,
                ticks: Number(f[11]) + Number(f[12]), // utime + stime
                threads: Number(f[17]),
                startTicks: Number(f[19]),
            });
        } catch {}
    });
    return table;
}

// VmRSS / VmHWM from /proc/<pid>/status, in kB. Undefined for kernel threads and vanished pids.
async function readMemory(pid: number): Promise<{ rssKb?: number; peakRssKb?: number }> {
    try {
        const status = await readFile(`/proc/${pid}/status`, 'utf8');
        const rssMatch = VM_RSS_RE.exec(status);
        const hwmMatch = VM_HWM_RE.exec(status);
        return {
            rssKb: rssMatch ? Number(rssMatch[1]) : undefined,
            peakRssKb: hwmMatch ? Number(hwmMatch[1]) : undefined,
        };
    } catch {
        return {};
    }
}

async function readCommand(pid: number, fallback: string): Promise<string> {
    try {
        const cmd = (await readFile(`/proc/${pid}/cmdline`, 'utf8')).split('\0').filter(Boolean).join(' ');
        const redacted = redactSecrets(cmd || fallback);
        return redacted.length > MAX_COMMAND_CHARS ? `${redacted.slice(0, MAX_COMMAND_CHARS)}…` : redacted;
    } catch {
        return fallback;
    }
}

async function readFirst(...paths: string[]): Promise<string | undefined> {
    for (const p of paths) {
        try {
            return (await readFile(p, 'utf8')).trim();
        } catch {}
    }
    return undefined;
}

const mb = (kb: number | undefined) => (kb === undefined ? undefined : Math.round(kb / 102.4) / 10);
const round1 = (n: number) => Math.round(n * 10) / 10;

// Container-wide numbers so per-plugin figures have a denominator. cgroup v2 first, v1 second;
// "max" (v2) or a near-2^63 value (v1) means no limit.
async function readContainer() {
    const bytes = (v: string | undefined) => {
        if (!v || v === 'max') return undefined;
        const n = Number(v);
        return Number.isFinite(n) && n < 2 ** 60 ? n : undefined;
    };
    const [usedRaw, limitRaw, cpuMax] = await Promise.all([
        readFirst('/sys/fs/cgroup/memory.current', '/sys/fs/cgroup/memory/memory.usage_in_bytes'),
        readFirst('/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory/memory.limit_in_bytes'),
        readFirst('/sys/fs/cgroup/cpu.max'),
    ]);
    const used = bytes(usedRaw);
    const limit = bytes(limitRaw);
    let cpuLimit: number | undefined;
    if (cpuMax) {
        const [quota, period] = cpuMax.split(/\s+/);
        if (quota !== 'max' && Number(period) > 0) cpuLimit = round1(Number(quota) / Number(period));
    }
    return {
        cpuCores: os.cpus().length,
        cpuLimitCores: cpuLimit,
        loadAverage: os.loadavg().map(n => Math.round(n * 100) / 100),
        memoryUsedMB: used === undefined ? undefined : mb(used / 1024),
        memoryLimitMB: limit === undefined ? undefined : mb(limit / 1024),
        hostMemoryTotalMB: mb(os.totalmem() / 1024),
        hostMemoryFreeMB: mb(os.freemem() / 1024),
    };
}

export const getPluginStatsInput = z.object({
    pluginId: z
        .string()
        .optional()
        .describe('npm package id to report on, e.g. "scrypted-kasa". Omit for every running plugin.'),
    sampleMs: z
        .number()
        .int()
        .min(200)
        .max(5000)
        .optional()
        .describe('CPU sampling window in milliseconds (default 1000). CPU % is the average over this window.'),
    sortBy: z
        .enum(['memory', 'cpu'])
        .optional()
        .describe('Order plugins by total memory or total CPU, highest first (default memory).'),
});

export async function getPluginStats(args: z.infer<typeof getPluginStatsInput>) {
    if (process.platform !== 'linux') {
        throw new Error(`get_plugin_stats reads Linux /proc and is unavailable on ${process.platform}`);
    }
    const sampleMs = args.sampleMs ?? 1000;

    let pluginIds: string[];
    if (args.pluginId) {
        pluginIds = [args.pluginId];
    } else {
        const state = systemManager.getSystemState();
        pluginIds = [
            ...new Set(
                Object.values(state)
                    .map((d: any) => d?.pluginId?.value as string | undefined)
                    .filter((id): id is string => !!id),
            ),
        ];
    }

    const plugins = await getComponent<PluginComponent>('plugins');
    const pids = await Promise.all(
        pluginIds.map(async id => {
            try {
                return { pluginId: id, pid: (await plugins.getPluginInfo(id))?.pid };
            } catch {
                return { pluginId: id, pid: undefined };
            }
        }),
    );

    const before = await readProcTable();
    const t0 = process.hrtime.bigint();
    await new Promise(resolve => setTimeout(resolve, sampleMs));
    const [after, uptimeRaw, container] = await Promise.all([
        readProcTable(),
        readFirst('/proc/uptime'),
        readContainer(),
    ]);
    const elapsedSec = Number(process.hrtime.bigint() - t0) / 1e9;
    const uptimeSec = Number(uptimeRaw?.split(/\s+/)[0] ?? 0);

    const children = new Map<number, number[]>();
    for (const p of after.values()) {
        const list = children.get(p.ppid);
        if (list) list.push(p.pid);
        else children.set(p.ppid, [p.pid]);
    }
    const pluginPids = new Set(pids.map(p => p.pid).filter((p): p is number => p !== undefined));

    const pluginDescendants = new Map<number, number[]>();
    const pidsToDescribe = new Set<number>();
    const cmdlinePids = new Set<number>();
    for (const { pid } of pids) {
        if (pid === undefined || !after.has(pid)) continue;
        pidsToDescribe.add(pid);
        const desc: number[] = [];
        const stack = [...(children.get(pid) ?? [])];
        while (stack.length) {
            const c = stack.pop()!;
            // Never fold another plugin's host into this one's totals.
            if (pluginPids.has(c)) continue;
            desc.push(c);
            pidsToDescribe.add(c);
            cmdlinePids.add(c);
            stack.push(...(children.get(c) ?? []));
        }
        pluginDescendants.set(pid, desc);
    }
    if (after.has(process.ppid)) pidsToDescribe.add(process.ppid);

    interface ProcDescription {
        pid: number;
        cpuPercent: number;
        rssMB: number | undefined;
        peakRssMB: number | undefined;
        threads: number;
        uptimeSec: number;
    }

    const described = new Map<number, ProcDescription>();
    const commands = new Map<number, string>();

    await Promise.all([
        runWithConcurrency([...pidsToDescribe], PROC_READ_CONCURRENCY, async pid => {
            const now = after.get(pid)!;
            const prev = before.get(pid);
            // A pid absent from the first snapshot (or recycled to a new process with a different
            // startTicks) started inside the window; measure from zero.
            const prevTicks = prev && prev.startTicks === now.startTicks ? prev.ticks : 0;
            const cpu = Math.max(0, ((now.ticks - prevTicks) / CLK_TCK / elapsedSec) * 100);
            const mem = await readMemory(pid);
            described.set(pid, {
                pid,
                cpuPercent: round1(cpu),
                rssMB: mb(mem.rssKb),
                peakRssMB: mb(mem.peakRssKb),
                threads: now.threads,
                uptimeSec: Math.max(0, Math.round(uptimeSec - now.startTicks / CLK_TCK)),
            });
        }),
        runWithConcurrency([...cmdlinePids], PROC_READ_CONCURRENCY, async pid => {
            commands.set(pid, await readCommand(pid, after.get(pid)!.comm));
        }),
    ]);

    const results = pids.map(({ pluginId, pid }) => {
        // A pid that isn't in our /proc either isn't running or lives on a cluster worker.
        if (pid === undefined || !after.has(pid)) {
            return { pluginId, running: false as const, pid };
        }
        const self = described.get(pid)!;
        const descendants = (pluginDescendants.get(pid) ?? []).map(c => ({
            ...described.get(c)!,
            command: commands.get(c)!,
        }));
        descendants.sort((a, b) => (b.rssMB ?? 0) - (a.rssMB ?? 0));
        return {
            pluginId,
            running: true as const,
            ...self,
            children: descendants,
            totalCpuPercent: round1(self.cpuPercent + descendants.reduce((s, d) => s + d.cpuPercent, 0)),
            totalRssMB: round1((self.rssMB ?? 0) + descendants.reduce((s, d) => s + (d.rssMB ?? 0), 0)),
        };
    });

    const key = args.sortBy === 'cpu' ? 'totalCpuPercent' : 'totalRssMB';
    results.sort((a, b) => ((b as any)[key] ?? -1) - ((a as any)[key] ?? -1));

    // Our own parent is the Scrypted server process that forks every plugin. Report it on its
    // own (no descendants) so its share isn't double-counted with the plugins.
    const server = described.get(process.ppid);

    return {
        sampleMs,
        note: 'cpuPercent is per core (100 = one full core). RSS sums over-count memory shared between processes.',
        container,
        server,
        plugins: results,
    };
}
