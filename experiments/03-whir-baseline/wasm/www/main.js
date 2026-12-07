// Drives the benchmark: each task runs in a new dedicated worker (fresh instance and memory),
// progress goes to POST /log and the report to POST /results.
const q = new URLSearchParams(location.search);
const variant = q.get('variant') ?? 'st';
const threads = variant === 'mt' ? Number(q.get('threads') ?? 8) : 1;
const env = q.get('env') ?? `wasm-chromium-${threads}t`;
const ks = (q.get('ks') ?? '16,18,20,22').split(',').map(Number);
const lirs = (q.get('lirs') ?? '2,3,4,5').split(',').map(Number);
const reps = Number(q.get('reps') ?? 5);
const proveOpts = {
  ff: Number(q.get('ff') ?? 4),
  pow: Number(q.get('pow') ?? 16),
  profile: Number(q.get('profile') ?? 100),
  limitMs: Number(q.get('maxRunS') ?? 120) * 1000,
  slowMs: Number(q.get('slowRunS') ?? 30) * 1000,
};
const grind = (q.get('grind') ?? '16:20,20:10,24:5,28:3').split(',').map((s) => s.split(':').map(Number));
const taskTimeoutMs = Number(q.get('timeoutMin') ?? 20) * 60_000;

async function log(msg) {
  document.getElementById('log').textContent += msg + '\n';
  await fetch('/log', { method: 'POST', body: `[${env}] ${msg}` }).catch(() => {});
}

// One configuration or grinding size, with the host's load average when it started.
async function unit(msg) {
  const started = new Date().toISOString();
  const loadavg_before = await fetch('/loadavg', { method: 'POST' })
    .then((r) => r.json())
    .catch(() => null);
  const r = await inWorker(msg);
  const meta = { started, loadavg_before };
  if (r.ok) Object.assign(r.out, meta);
  else Object.assign(r, meta);
  return r;
}

function inWorker(msg) {
  return new Promise((resolve) => {
    const w = new Worker('./bench_worker.js', { type: 'module' });
    const done = (r) => {
      clearTimeout(timer);
      w.terminate();
      resolve(r);
    };
    const timer = setTimeout(() => done({ ok: false, error: `no result after ${taskTimeoutMs / 60000} min` }), taskTimeoutMs);
    w.onmessage = ({ data }) => done(data);
    w.onerror = (e) => done({ ok: false, error: `worker error: ${e.message}` });
    w.postMessage(msg);
  });
}

const report = {
  env,
  runtime: navigator.userAgent,
  cross_origin_isolated: self.crossOriginIsolated,
  hardware_concurrency: navigator.hardwareConcurrency,
  started: new Date().toISOString(),
  variant,
  threads,
  build: null,
  timing_note:
    'prove_ms = commit + open (grinding included), witness generation excluded; timed in-module with performance.now(). ' +
    'Each config in a fresh dedicated Worker: one verified warm-up proof (seed 1), then timed proofs (seeds 2..). memory_bytes = linear memory after the runs (high-water mark).',
  prove: [],
  grind: [],
};

function take(r) {
  const out = r.ok ? r.out : { feasible: false, reason: r.error, started: r.started, loadavg_before: r.loadavg_before };
  if (out.build_info) {
    report.build ??= out.build_info;
    delete out.build_info;
  }
  return out;
}

if (variant === 'mt' && !self.crossOriginIsolated) await log('ERROR: page is not cross-origin isolated; SharedArrayBuffer unavailable');
if (!q.has('noProve')) {
  for (const k of ks) {
    for (const lir of lirs) {
      const r = take(await unit({ task: 'prove', variant, threads, k, lir, reps, ...proveOpts }));
      report.prove.push({ k, lir, ff: proveOpts.ff, pow: proveOpts.pow, profile: proveOpts.profile, ...r });
      await log(
        r.feasible
          ? `k=${k} lir=${lir}: median ${r.prove_ms_median} ms p95 ${r.prove_ms_p95} ms mem ${(r.memory_bytes / 2 ** 20).toFixed(0)} MiB (n=${r.reps})`
          : `k=${k} lir=${lir}: INFEASIBLE: ${r.reason}`,
      );
    }
  }
}
if (!q.has('noGrind')) {
  for (const [bits, greps] of grind) {
    const r = take(await unit({ task: 'grind', variant, threads, bits, greps }));
    report.grind.push({ bits, ...r });
    await log(`grind ${bits} bits: median ${r.grind_ms_median} ms, ${r.hashes_per_s} H/s, witnesses ${r.witnesses ?? r.reason}`);
  }
}
report.finished = new Date().toISOString();
await fetch('/results', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report) });
await log('done');
