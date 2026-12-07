// Time the WASM prover under Node. Each configuration runs in its own child process (a fresh
// instance, so the memory figure belongs to that configuration alone).
//
//   node run_node.mjs --variant st --env wasm-node-1t --out ../results/wasm/wasm-node-1t.json
//   node run_node.mjs --variant mt --threads 8 --env wasm-node-8t --out ../results/wasm/wasm-node-8t.json
//
// Options: --ks 16,18,20,22  --lirs 2,3,4,5  --ff 4  --pow 16  --profile 100  --reps 5
//          --grind 16:20,20:10,24:5,28:3 (bits:reps)  --no-prove  --no-grind  --resume
//          --maxRunS 120  --slowRunS 30 (0 disables either limit)

import { spawnSync } from 'node:child_process';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runProve, runGrind } from './bench_core.mjs';
import { existsSync, readFileSync } from 'node:fs';
import { DEFAULTS, download, gitHead, here, hostInfo, parseArgs, proveOpts } from './node_common.mjs';

async function loadPkg(variant, threads) {
  if (variant === 'mt') (await import('./node_worker_shim.mjs')).installMainThreadGlobals();
  const dir = path.join(here, 'pkg', variant);
  const pkg = await import(path.join(dir, 'whir_wasm.js'));
  await pkg.default({ module_or_path: await readFile(path.join(dir, 'whir_wasm_bg.wasm')) });
  if (variant === 'mt') await pkg.initThreadPool(threads);
  return pkg;
}

async function child(a) {
  const pkg = await loadPkg(a.variant, Number(a.threads));
  const out =
    a.child === 'prove'
      ? runProve(pkg, { k: Number(a.k), lir: Number(a.lir), reps: Number(a.reps), ...proveOpts(a) })
      : runGrind(pkg, { bits: Number(a.bits), reps: Number(a.greps) });
  out.rayon_threads = pkg.rayon_threads();
  out.build_info = JSON.parse(pkg.build_info());
  process.stdout.write(JSON.stringify(out) + '\n');
  process.exit(0); // rayon workers never return
}

// One configuration or one grinding size, in a fresh process.
async function runChild(a, extra) {
  const pass = ['variant', 'threads', 'reps', 'ff', 'pow', 'profile', 'maxRunS', 'slowRunS'].flatMap((o) => [`--${o}`, String(a[o])]);
  const args = [fileURLToPath(import.meta.url), '--child', ...extra, ...pass];
  const started = new Date().toISOString();
  const loadavg_before = os.loadavg();
  const r = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 40 * 60 * 1000, maxBuffer: 1 << 26 });
  const loadavg_after = os.loadavg();
  const meta = { started, loadavg_before, loadavg_after };
  const line = (r.stdout || '').trim().split('\n').pop();
  if (r.status === 0 && line) return { ...JSON.parse(line), ...meta };
  return { feasible: false, reason: `child exited ${r.status ?? r.signal}: ${(r.stderr || '').trim().slice(-800)}`, ...meta };
}

async function main() {
  const a = parseArgs(process.argv.slice(2), DEFAULTS);
  if (a.child) return child(a);
  const threads = a.variant === 'mt' ? Number(a.threads) : 1;
  const env = a.env ?? `wasm-node-${threads}t`;
  const report = {
    env,
    runtime: `Node ${process.version} (V8 ${process.versions.v8})`,
    host: hostInfo(),
    git_head: gitHead(),
    started: new Date().toISOString(),
    variant: a.variant,
    threads,
    build: null,
    download: download(a.variant),
    timing_note:
      'prove_ms = commit + open (grinding included), witness generation excluded; timed in-module with performance.now(). ' +
      'Each config in a fresh process: one verified warm-up proof (seed 1), then timed proofs (seeds 2..). memory_bytes = linear memory after the runs (high-water mark).',
    prove: [],
    grind: [],
  };
  // --resume: keep the rows already in --out and run only the missing ones.
  if (a.resume && existsSync(a.out)) {
    const old = JSON.parse(readFileSync(a.out, 'utf8'));
    Object.assign(report, { started: old.started, build: old.build, prove: old.prove, grind: old.grind, resumed: [...(old.resumed ?? []), new Date().toISOString()] });
  }
  const same = (r) => (r.ff ?? 4) === Number(a.ff) && (r.pow ?? 16) === Number(a.pow) && (r.profile ?? 100) === Number(a.profile);
  const have = (k, lir) => report.prove.some((r) => r.k === k && r.lir === lir && same(r));
  const haveGrind = (bits) => report.grind.some((r) => r.bits === bits);
  const save = async () => {
    await mkdir(path.dirname(path.resolve(a.out)), { recursive: true });
    await writeFile(a.out, JSON.stringify(report, null, 2) + '\n');
  };
  const take = (r) => {
    if (r.build_info) {
      report.build ??= r.build_info;
      delete r.build_info;
    }
    return r;
  };
  if (!a.noProve) {
    for (const k of a.ks.split(',').map(Number)) {
      for (const lir of a.lirs.split(',').map(Number)) {
        if (have(k, lir)) continue;
        const r = take(await runChild(a, ['prove', '--k', String(k), '--lir', String(lir)]));
        report.prove.push({ k, lir, ff: Number(a.ff), pow: Number(a.pow), profile: Number(a.profile), ...r });
        const msg = r.feasible
          ? `median ${r.prove_ms_median} ms p95 ${r.prove_ms_p95} ms mem ${(r.memory_bytes / 2 ** 20).toFixed(0)} MiB (n=${r.reps}) load ${r.loadavg_before[0].toFixed(1)}`
          : `INFEASIBLE: ${r.reason}`;
        console.error(`[${env}] k=${k} lir=${lir} ff=${a.ff} pow=${a.pow} p=${a.profile}: ${msg}`);
        await save();
      }
    }
  }
  if (!a.noGrind) {
    for (const spec of a.grind.split(',')) {
      const [bits, greps] = spec.split(':').map(Number);
      if (haveGrind(bits)) continue;
      const r = take(await runChild(a, ['grind', '--bits', String(bits), '--greps', String(greps)]));
      report.grind.push({ bits, ...r });
      console.error(`[${env}] grind ${bits} bits: median ${r.grind_ms_median} ms, ${r.hashes_per_s} H/s, witnesses ${r.witnesses}`);
      await save();
    }
  }
  report.finished = new Date().toISOString();
  await save();
  process.exit(0);
}

await main();
