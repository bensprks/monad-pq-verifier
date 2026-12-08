// Experiment 15 benchmark page: runs preset suites of proving and grinding jobs, one fresh
// worker (and wasm instance) per job, and keeps every result in localStorage so a tab that the
// browser kills for memory can be reloaded and resumed.

const $ = (id) => document.getElementById(id);
const KEY = { results: 'exp15.results', queue: 'exp15.queue', running: 'exp15.running', device: 'exp15.device' };
const GiB = 2 ** 30, MiB = 2 ** 20;
const params = new URLSearchParams(location.search);
const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } };
const save = (k, v) => localStorage.setItem(k, JSON.stringify(v));
const log = (msg) => { $('log').textContent += `[${new Date().toISOString().slice(11, 19)}] ${msg}\n`; };

let presets = null;
let current = null; // { worker, reject }
let stopRequested = false;
window.exp15 = { done: false, results: [] };

function simdSupported() {
  // (module (func (result v128) i32.const 0 i8x16.splat i8x16.popcnt))
  const bytes = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11]);
  try { return WebAssembly.validate(bytes); } catch { return false; }
}

function environment() {
  return {
    userAgent: navigator.userAgent,
    platform: navigator.userAgentData?.platform ?? navigator.platform ?? null,
    hardwareConcurrency: navigator.hardwareConcurrency ?? null,
    deviceMemoryGiB: navigator.deviceMemory ?? null,
    crossOriginIsolated: self.crossOriginIsolated === true,
    sharedArrayBuffer: typeof SharedArrayBuffer === 'function',
    wasmSimd: simdSupported(),
    secureContext: self.isSecureContext === true,
  };
}

const fmtMs = (ms) => (ms == null ? '' : ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms.toFixed(0)} ms`);
const fmtBytes = (b) => (b == null ? '' : b >= GiB ? `${(b / GiB).toFixed(2)} GiB` : `${(b / MiB).toFixed(0)} MiB`);
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); const n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : null; };

const dump = () => JSON.stringify({ page: 'exp15', exported: new Date().toISOString(), device: $('device').value || null, env: environment(), results: load(KEY.results, []) }, null, 1);

// Hand the results to the computer serving the page (serve.py --reports DIR).
async function sendReport() {
  try {
    const r = await fetch('./report', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: dump() });
    const msg = r.ok ? `Results sent: ${await r.text()}` : `The server did not accept results (${r.status}); start serve.py with --reports DIR, or download them instead.`;
    $('status').textContent = msg;
    log(msg);
    return r.ok;
  } catch (e) {
    $('status').textContent = `Could not send results: ${e}`;
    return false;
  }
}

function renderEnv() {
  const env = environment();
  const rows = [
    ['Threads available', `${env.hardwareConcurrency}`],
    ['Cross-origin isolated (threads)', env.crossOriginIsolated ? 'yes' : 'no: the single-thread build runs; serve with COOP/COEP over HTTPS or localhost for threads'],
    ['WebAssembly SIMD', env.wasmSimd ? 'yes' : 'no: this browser cannot run the build'],
    ['Device memory (Chrome hint)', env.deviceMemoryGiB ? `${env.deviceMemoryGiB} GiB` : 'n/a'],
    ['User agent', env.userAgent],
  ];
  $('env').innerHTML = rows.map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join('');
}

function renderResults() {
  const results = load(KEY.results, []);
  window.exp15.results = results;
  const groups = new Map();
  for (const r of results) {
    const key = [r.label, r.prover, r.threads, r.build, r.capBytes].join('|');
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }
  const rows = [];
  for (const rs of groups.values()) {
    const r0 = rs[0];
    const ok = rs.filter((r) => r.ok);
    const failed = rs.filter((r) => !r.ok);
    let time = '', mem = '', heap = '', proof = '', same = '', status = '';
    if (r0.kind === 'grind') {
      const rate = median(ok.map((r) => r.hashesPerS));
      time = rate ? `${(rate / 1e6).toFixed(2)} MH/s` : '';
      mem = fmtBytes(Math.max(...ok.map((r) => r.peakMemoryBytes ?? 0)) || null);
    } else {
      time = fmtMs(median(ok.map((r) => r.proveMs)));
      mem = fmtBytes(Math.max(...ok.map((r) => r.peakMemoryBytes ?? 0)) || null);
      heap = fmtBytes(Math.max(...ok.map((r) => r.peakHeapBytes ?? 0)) || null);
      proof = ok.length ? `${(ok[0].proofBytes / 1024).toFixed(1)} KiB` : '';
      const sames = ok.map((r) => r.sameAsNative).filter((x) => x != null);
      same = sames.length ? (sames.every(Boolean) ? '<span class="ok">yes</span>' : '<span class="bad">NO</span>') : '';
    }
    const crashed = failed.filter((r) => r.status === 'crashed').length;
    status = `${ok.length}/${rs.length} ok` + (crashed ? `, <span class="bad">${crashed} tab crash</span>` : '') +
      (failed.length - crashed ? `, <span class="bad">${failed.length - crashed} failed</span>` : '');
    rows.push(`<tr><td>${r0.label}</td><td>${r0.prover ?? ''}</td><td>${r0.threads ?? ''}${r0.build === 'st' ? ' (st)' : ''}</td>
      <td>${time}</td><td>${mem}</td><td>${heap}</td><td>${proof}</td><td>${same}</td><td>${status}</td></tr>`);
  }
  $('results').tBodies[0].innerHTML = rows.join('');
}

function threadsChoice(item) {
  const hw = navigator.hardwareConcurrency || 1;
  if (item.threads === 1) return 1;
  const n = Number($('threads').value);
  return n > 0 ? Math.min(hw, n) : hw;
}

function runTask(task) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./job-worker.js', import.meta.url), { type: 'module' });
    const timer = setTimeout(() => { worker.terminate(); reject(new Error('timed out after 30 min')); }, 30 * 60 * 1000);
    current = { worker, reject };
    worker.onmessage = ({ data }) => { clearTimeout(timer); worker.terminate(); resolve(data); };
    worker.onerror = (e) => { clearTimeout(timer); worker.terminate(); reject(new Error(e.message || 'worker error')); };
    worker.postMessage({ kind: task.kind, job: task.job, threads: task.threads, maxMemoryBytes: task.capBytes });
  });
}

function record(task, reply, wallMs, error) {
  const o = reply?.outcome;
  const r = {
    time: new Date().toISOString(),
    device: $('device').value.trim() || null,
    env: environment(),
    suite: task.suite,
    label: task.label,
    kind: task.kind,
    prover: task.kind === 'prove' ? task.job.prover : null,
    rep: task.rep,
    threadsRequested: task.threads,
    threads: reply?.threads ?? null,
    poolThreads: reply?.poolThreads ?? null,
    build: reply?.build ?? null,
    capBytes: task.capBytes,
    grantedMaxMemoryBytes: reply?.maxMemoryBytes ?? null,
    refusedReservations: reply?.refusedReservations ?? [],
    ok: !!(reply && reply.ok) && !error,
    status: error ? 'failed' : reply?.ok ? 'ok' : 'failed',
    error: error ? String(error) : reply?.error ?? null,
    peakMemoryBytes: reply?.memoryBytes ?? null,
    initMs: reply?.initMs ?? null,
    wallMs,
    job: task.job,
  };
  if (o && task.kind === 'prove') {
    Object.assign(r, {
      proveMs: o.prove_ms,
      phases: o.phases ?? null,
      peakHeapBytes: o.peak_heap_bytes,
      proofBytes: o.proof_bytes,
      proofDigest: o.proof_digest,
      expectedDigest: task.expectedDigest ?? null,
      sameAsNative: task.expectedDigest ? o.proof_digest === task.expectedDigest : null,
      verified: o.verified,
    });
  }
  if (o && task.kind === 'grind') {
    Object.assign(r, { hashesPerS: o.hashes_per_s, hashes: o.hashes, totalMs: o.total_ms, trials: o.trials, expectedMsAt: o.expected_ms_at });
  }
  const results = load(KEY.results, []);
  results.push(r);
  save(KEY.results, results);
  renderResults();
  return r;
}

async function drain() {
  $('run').disabled = $('run-custom').disabled = true;
  $('stop').disabled = false;
  $('resume').hidden = true;
  stopRequested = false;
  let q = load(KEY.queue, null);
  while (q && q.index < q.tasks.length && !stopRequested) {
    const task = q.tasks[q.index];
    $('status').textContent = `Running ${q.index + 1}/${q.tasks.length}: ${task.label} (${task.kind === 'prove' ? task.job.prover : 'grind'}, rep ${task.rep + 1}, ${task.threads} thr.)`;
    log($('status').textContent);
    save(KEY.running, task);
    const t0 = performance.now();
    let reply = null, error = null;
    try { reply = await runTask(task); } catch (e) { error = e; }
    localStorage.removeItem(KEY.running);
    const r = record(task, reply, performance.now() - t0, error);
    log(r.ok ? `  ok: ${r.kind === 'grind' ? (r.hashesPerS / 1e6).toFixed(2) + ' MH/s' : fmtMs(r.proveMs) + ', ' + fmtBytes(r.peakMemoryBytes)}` : `  failed: ${r.error}`);
    q.index += 1;
    save(KEY.queue, q);
    await new Promise((res) => setTimeout(res, 1500)); // let the old instance's memory go
  }
  current = null;
  if (q && q.index >= q.tasks.length) localStorage.removeItem(KEY.queue);
  $('status').textContent = stopRequested ? 'Stopped.' : 'Done.';
  $('run').disabled = $('run-custom').disabled = false;
  $('stop').disabled = true;
  if (params.get('report') === '1' && !stopRequested) window.exp15.reported = await sendReport();
  window.exp15.done = true;
  document.title = 'exp15 done';
}

function enqueue(name, items) {
  const reps = Math.max(1, Number($('reps').value) || 1);
  const capBytes = Number($('cap').value);
  const tasks = [];
  for (const item of items) {
    const n = item.kind === 'grind' ? 1 : reps;
    for (let rep = 0; rep < n; rep++) {
      tasks.push({ suite: name, label: item.label, kind: item.kind, job: item.job, expectedDigest: item.expected_digest ?? null, rep, threads: threadsChoice(item), capBytes });
    }
  }
  save(KEY.queue, { suite: name, tasks, index: 0 });
  return drain();
}

async function main() {
  renderEnv();
  $('device').value = params.get('device') ?? load(KEY.device, '');
  $('device').onchange = () => save(KEY.device, $('device').value);
  const hw = navigator.hardwareConcurrency || 1;
  const opts = ['max', ...[16, 8, 4, 2, 1].filter((t) => t < hw)];
  const want = Number(params.get('threads'));
  if (want > 0 && want < hw && !opts.includes(want)) opts.push(want);
  $('threads').innerHTML = opts.map((t) => `<option value="${t}">${t === 'max' ? `all (${hw})` : t}</option>`).join('');
  if (!self.crossOriginIsolated) $('threads').disabled = true;
  presets = await fetch('./presets.json').then((r) => r.json());
  $('suite').innerHTML = Object.entries(presets.suites).map(([k, s]) => `<option value="${k}">${s.label}</option>`).join('');
  const note = () => { const s = presets.suites[$('suite').value]; $('suite-note').textContent = `${s.note} (${s.items.length} jobs)`; };
  $('suite').onchange = note;
  for (const [id, p] of [['suite', 'suite'], ['threads', 'threads'], ['reps', 'reps'], ['cap', 'cap']]) if (params.has(p)) $(id).value = params.get(p);
  if (want >= hw) $('threads').value = 'max';
  note();
  $('custom').value = JSON.stringify(presets.suites.smoke.items, null, 1);

  // A job that was running when the page last closed never reported: the tab most likely died.
  const running = load(KEY.running, null);
  if (running) {
    localStorage.removeItem(KEY.running);
    const results = load(KEY.results, []);
    results.push({ time: new Date().toISOString(), device: $('device').value || null, env: environment(), suite: running.suite, label: running.label,
      kind: running.kind, prover: running.job?.prover ?? null, rep: running.rep, threadsRequested: running.threads, capBytes: running.capBytes,
      ok: false, status: 'crashed', error: 'the tab closed or reloaded during this job (likely out of memory)', job: running.job });
    save(KEY.results, results);
    const q = load(KEY.queue, null);
    if (q) { q.index += 1; save(KEY.queue, q); }
  }
  renderResults();
  const q = load(KEY.queue, null);
  if (q && q.index < q.tasks.length) {
    $('resume').hidden = false;
    $('resume').textContent = `Resume "${q.suite}" (${q.tasks.length - q.index} jobs left)`;
  }

  $('run').onclick = () => enqueue($('suite').value, presets.suites[$('suite').value].items);
  $('run-custom').onclick = () => enqueue('custom', JSON.parse($('custom').value));
  $('resume').onclick = () => drain();
  $('stop').onclick = () => { stopRequested = true; if (current) { current.worker.terminate(); current.reject(new Error('stopped')); } };
  $('clear').onclick = () => { if (confirm('Delete all stored results?')) { localStorage.removeItem(KEY.results); localStorage.removeItem(KEY.queue); renderResults(); } };
  $('send').onclick = sendReport;
  $('download').onclick = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([dump()], { type: 'application/json' }));
    const dev = ($('device').value || 'device').replace(/[^A-Za-z0-9]+/g, '-').toLowerCase();
    a.download = `exp15-${dev}-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
  };
  $('copy').onclick = async () => { await navigator.clipboard.writeText(dump()); $('status').textContent = 'Results copied.'; };
  if (params.get('auto') === '1') enqueue($('suite').value, presets.suites[$('suite').value].items);
}

main().catch((e) => { $('status').textContent = `Error: ${e}`; log(String(e.stack || e)); });
