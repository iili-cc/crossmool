#!/usr/bin/env node
/*
 * crossmool perf / stress smoke gate (C and C++).
 *
 * Runs the two perf_smoke binaries, parses their machine-readable output and
 * asserts only on order-of-magnitude disasters (10x-100x slowdown, memory or
 * handle leaks). It is deliberately NOT a benchmark: the pass floors are the
 * measured baseline divided by 20, so normal CI jitter (or a slower machine)
 * can never turn this red. Numbers are for trend watching, never for ranking
 * one language against another.
 *
 * Usage:
 *   node testcase/perf-smoke/run-perf-smoke.mjs
 *   PERF_SCALE=0.2 node testcase/perf-smoke/run-perf-smoke.mjs   # slow CI
 *
 * Exit code: 0 = all gates passed, 1 = at least one gate failed.
 */

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');

const BINARIES = [
    {
        key: 'C',
        tag: 'c',
        label: 'C (crossmool C API)',
        exe: path.join(repoRoot, 'c', 'crossmool', 'build131', 'tests', 'Release', 'perf_smoke.exe'),
    },
    {
        key: 'C++',
        tag: 'cpp',
        label: 'C++ (SM2Util/SM3Util/SM4Util)',
        exe: path.join(repoRoot, 'cpp', 'crossmool', 'build131', 'bin', 'Release', 'perf_smoke.exe'),
    },
];

/*
 * Measured baselines (ops/sec) on the reference machine documented in README.md:
 * Windows 11 26200, i7/u7-class desktop CPU, MSVC Release (/O2 /MD), 2026-12-29,
 * PERF_SCALE=1 (20000 / 20000 / 200 / 100000 rounds).
 *
 * The gate floor is baseline / 20, rounded DOWN to a readable value (see
 * passFloor() below), i.e. a case only fails after a ~20x-30x collapse.
 */
const BASELINE_OPS_PER_SEC = {
    c: {
        sm4_gcm_1k: 15913,
        sm3_digest_4k: 52007,
        sm2_sign_verify: 313,
        sm4_gcm_soak: 58773,
    },
    cpp: {
        sm4_gcm_1k: 1087,
        sm3_digest_4k: 32657,
        sm2_sign_verify: 218,
        sm4_gcm_soak: 2911,
    },
};

/* Leak ceilings. Observed RSS deltas per case are 0-352 KiB and every handle
 * delta is 0, so these are ~20x-50x headroom: they fire on a real leak (the
 * soak case would climb by megabytes) and never on allocator noise. */
const LIMITS = {
    rssDeltaKb: 8192,        // per case: RSS growth between loop start and end
    soakRssGrowthKb: 16384,  // soak case: max(sample) - min(sample) across the run
    handleDelta: 16,         // per case: process handle count delta
};

const CASES = ['sm4_gcm_1k', 'sm3_digest_4k', 'sm2_sign_verify', 'sm4_gcm_soak'];

const scale = (() => {
    const raw = process.env.PERF_SCALE;
    if (raw === undefined || raw.trim() === '') return 1;
    const n = Number(raw);
    if (!Number.isFinite(n) || n <= 0) {
        console.error(`[perf] invalid PERF_SCALE="${raw}" (expected a positive number such as 0.2)`);
        process.exit(1);
    }
    return n;
})();

/* Workload sizes. The soak floor of 1000 keeps the RSS sampling meaningful
 * (the binaries sample every min(10000, ops/10) rounds) even at tiny scales. */
const requestedOps = {
    PERF_OPS: Math.max(1, Math.round(20000 * scale)),
    PERF_SIGN_OPS: Math.max(1, Math.round(200 * scale)),
    PERF_SOAK_OPS: Math.max(1000, Math.round(100000 * scale)),
};

/** Floor = baseline/20 rounded DOWN to one significant digit (readable, looser). */
function passFloor(baseline) {
    const raw = baseline / 20;
    const magnitude = Math.pow(10, Math.floor(Math.log10(raw)));
    return Math.floor(raw / magnitude) * magnitude;
}

/** Parse `PERF key=value ...`, `PERF-RSS ...` and `PERF-HANDLE ...` lines. */
function parseOutput(stdout) {
    const cases = new Map();
    const rssSamples = new Map();
    const handles = new Map();

    for (const line of stdout.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed === '') continue;
        const space = trimmed.indexOf(' ');
        if (space < 0) continue;
        const kind = trimmed.slice(0, space);
        if (kind !== 'PERF' && kind !== 'PERF-RSS' && kind !== 'PERF-HANDLE') continue;

        const fields = {};
        for (const part of trimmed.slice(space + 1).split(/\s+/)) {
            const eq = part.indexOf('=');
            if (eq > 0) fields[part.slice(0, eq)] = part.slice(eq + 1);
        }
        if (!fields.case) continue;

        if (kind === 'PERF') {
            cases.set(fields.case, {
                caseName: fields.case,
                tag: fields.tag,
                ops: Number(fields.ops),
                ms: Number(fields.ms),
                opsPerSec: Number(fields.ops_per_sec),
                rssDeltaKb: Number(fields.rss_delta_kb),
            });
        } else if (kind === 'PERF-RSS') {
            const list = rssSamples.get(fields.case) ?? [];
            list.push({ ops: Number(fields.ops), rssKb: Number(fields.rss_kb) });
            rssSamples.set(fields.case, list);
        } else {
            handles.set(fields.case, {
                before: Number(fields.before),
                after: Number(fields.after),
                delta: Number(fields.delta),
            });
        }
    }
    return { cases, rssSamples, handles };
}

function pad(text, width) {
    return String(text).padEnd(width, ' ');
}

function padLeft(text, width) {
    return String(text).padStart(width, ' ');
}

const failures = [];

function check(failuresForCase, ok, message) {
    if (!ok) failuresForCase.push(message);
}

function runBinary(binary) {
    const rows = [];
    if (!existsSync(binary.exe)) {
        failures.push(`${binary.key}: executable not found: ${binary.exe}`);
        return rows;
    }

    const started = Date.now();
    const result = spawnSync(binary.exe, [], {
        encoding: 'utf8',
        env: { ...process.env, ...requestedOps },
        maxBuffer: 16 * 1024 * 1024,
        timeout: 30 * 60 * 1000,
        windowsHide: true,
    });
    const wallSeconds = (Date.now() - started) / 1000;

    if (result.error) {
        failures.push(`${binary.key}: failed to run (${result.error.message})`);
        return rows;
    }
    if (result.status !== 0) {
        const stderr = (result.stderr ?? '').trim().split(/\r?\n/).slice(-5).join(' | ');
        failures.push(`${binary.key}: exit code ${result.status} (expected 0)${stderr ? ` :: ${stderr}` : ''}`);
    }

    const parsed = parseOutput(result.stdout ?? '');
    const baseline = BASELINE_OPS_PER_SEC[binary.tag];

    for (const caseName of CASES) {
        const failuresForCase = [];
        const row = parsed.cases.get(caseName);
        if (!row) {
            failuresForCase.push('case did not report a PERF line (crashed or skipped?)');
            rows.push({ binary, caseName, row: null, failures: failuresForCase, wallSeconds });
            failures.push(...failuresForCase.map((m) => `${binary.key} ${caseName}: ${m}`));
            continue;
        }

        const expectedOps = requestedOps[
            caseName === 'sm2_sign_verify' ? 'PERF_SIGN_OPS'
                : caseName === 'sm4_gcm_soak' ? 'PERF_SOAK_OPS'
                    : 'PERF_OPS'
        ];
        check(failuresForCase, row.tag === binary.tag, `tag=${row.tag} expected ${binary.tag}`);
        check(failuresForCase, row.ops === expectedOps, `ops=${row.ops} expected ${expectedOps}`);
        check(failuresForCase, Number.isFinite(row.opsPerSec) && row.opsPerSec > 0, 'ops_per_sec is not a positive number');
        check(failuresForCase, Number.isFinite(row.ms) && row.ms > 0, 'ms is not a positive number');

        const floor = passFloor(baseline[caseName]);
        const okThroughput = row.opsPerSec >= floor;
        check(failuresForCase, okThroughput,
            `throughput ${row.opsPerSec} ops/s < floor ${floor} ops/s (baseline ${baseline[caseName]}/20)`);

        const okRss = row.rssDeltaKb <= LIMITS.rssDeltaKb;
        check(failuresForCase, okRss,
            `rss_delta_kb=${row.rssDeltaKb} > ${LIMITS.rssDeltaKb}`);

        const handle = parsed.handles.get(caseName);
        if (!handle) {
            check(failuresForCase, false, 'missing PERF-HANDLE line (handle stability not verifiable)');
        } else {
            check(failuresForCase, handle.delta <= LIMITS.handleDelta,
                `handle delta=${handle.delta} > ${LIMITS.handleDelta}`);
        }

        if (caseName === 'sm4_gcm_soak') {
            const samples = (parsed.rssSamples.get(caseName) ?? []).filter((s) => Number.isFinite(s.rssKb) && s.rssKb > 0);
            if (samples.length < 3) {
                check(failuresForCase, false, `soak printed only ${samples.length} RSS samples (expected >= 3)`);
            } else {
                const values = samples.map((s) => s.rssKb);
                const growth = Math.max(...values) - Math.min(...values);
                check(failuresForCase, growth <= LIMITS.soakRssGrowthKb,
                    `soak RSS growth ${growth} KiB > ${LIMITS.soakRssGrowthKb} KiB (samples: ${values.join(', ')})`);
            }
        }

        rows.push({ binary, caseName, row, failures: failuresForCase, wallSeconds });
        failures.push(...failuresForCase.map((m) => `${binary.key} ${caseName}: ${m}`));
    }

    const reported = new Set(parsed.cases.keys());
    for (const extra of reported) {
        if (!CASES.includes(extra)) {
            failures.push(`${binary.key}: unexpected case "${extra}" in output`);
        }
    }
    return rows;
}

console.log('[perf] crossmool perf/stress smoke — order-of-magnitude gate, not a benchmark');
console.log(`[perf] PERF_SCALE=${scale}  ops: sm4/sm3=${requestedOps.PERF_OPS}  `
    + `sm2=${requestedOps.PERF_SIGN_OPS}  soak=${requestedOps.PERF_SOAK_OPS}`);
console.log(`[perf] limits: rss_delta<=${LIMITS.rssDeltaKb} KiB, soak RSS growth<=${LIMITS.soakRssGrowthKb} KiB, `
    + `handle delta<=${LIMITS.handleDelta}`);
console.log('');

const allRows = [];
for (const binary of BINARIES) {
    allRows.push(...runBinary(binary));
}

console.log(`[perf] ${pad('lang', 4)} ${pad('case', 16)} ${padLeft('ops', 9)} ${padLeft('ms', 11)} `
    + `${padLeft('ops_per_sec', 17)} ${padLeft('rss_delta_kb', 18)}  result`);
for (const entry of allRows) {
    if (!entry.row) {
        console.log(`[perf] ${pad(entry.binary.key, 4)} ${pad(entry.caseName, 16)} `
            + `${padLeft('-', 9)} ${padLeft('-', 11)} ${padLeft('-', 17)} ${padLeft('-', 18)}  FAIL`);
        continue;
    }
    const r = entry.row;
    console.log(`[perf] ${pad(entry.binary.key, 4)} ${pad(entry.caseName, 16)} `
        + `ops=${padLeft(r.ops, 5)} ms=${padLeft(r.ms.toFixed(1), 8)} `
        + `ops_per_sec=${padLeft(r.opsPerSec.toFixed(0), 8)} `
        + `rss_delta_kb=${padLeft(r.rssDeltaKb, 5)}  `
        + `${entry.failures.length === 0 ? 'PASS' : 'FAIL'}`);
}

console.log('');
if (failures.length > 0) {
    console.log(`[perf] FAILED — ${failures.length} problem(s):`);
    for (const f of failures) {
        console.log(`[perf]   - ${f}`);
    }
    console.log('[perf] If this is a brand-new machine, re-measure (see README) rather than assuming a regression.');
    process.exit(1);
}
console.log(`[perf] ALL PASS — ${allRows.length} case runs (${BINARIES.length} binaries x ${CASES.length} cases)`);
process.exit(0);