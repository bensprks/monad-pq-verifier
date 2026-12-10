// Runs every job in pkg/jobs.json (written by scripts/browser_bench.py) `reps` times, each in a
// fresh Web Worker, and shows the results.
// With ?report=1 it posts them to the serving script (scripts/browser_bench.py), which saves them.
//
// URL parameters: threads (default: navigator.hardwareConcurrency), reps (default 1), report.

const params = new URLSearchParams(location.search);
const threads = Number(params.get('threads')) || navigator.hardwareConcurrency || 4;
const reps = Number(params.get('reps')) || 1;
const status = document.getElementById('status');
const tbody = document.querySelector('#results tbody');

function runOne(job) {
  return new Promise((resolve) => {
    const worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = ({ data }) => {
      worker.terminate();
      resolve(data);
    };
    worker.onerror = (e) => {
      worker.terminate();
      resolve({ ok: false, error: String(e.message || e) });
    };
    worker.postMessage({ job, threads });
  });
}

function row(job, out) {
  const tr = document.createElement('tr');
  const r = out.result || {};
  const cells = [
    job.name,
    job.prover,
    out.threads ?? '',
    r.prove_ms != null ? (r.prove_ms / 1000).toFixed(2) : out.error || 'error',
    out.memoryBytes != null ? (out.memoryBytes / 2 ** 20).toFixed(0) : '',
    r.proof_bytes ?? '',
    r.digest ? r.digest.slice(0, 14) : '',
  ];
  for (const c of cells) {
    const td = document.createElement('td');
    td.textContent = c;
    tr.appendChild(td);
  }
  tbody.appendChild(tr);
}

async function main() {
  const jobs = await fetch('pkg/jobs.json').then((r) => r.json());
  const isolated = self.crossOriginIsolated === true;
  const results = [];
  for (let rep = 0; rep < reps; rep++) {
    for (const job of jobs) {
      status.textContent = `rep ${rep + 1}/${reps}: ${job.name} (${job.prover})…`;
      const out = await runOne(job);
      results.push({ job, rep, ...out });
      row(job, out);
    }
  }
  status.textContent = isolated ? `done (${threads} threads)` : 'done (not cross-origin isolated: one thread)';
  const report = {
    page: 'monad-pq-browser-bench',
    userAgent: navigator.userAgent,
    hardwareConcurrency: navigator.hardwareConcurrency,
    crossOriginIsolated: isolated,
    threads,
    results,
  };
  if (params.get('report') === '1') {
    await fetch('/report', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(report) });
  }
}

main().catch((e) => {
  status.textContent = 'failed: ' + e;
  if (params.get('report') === '1') {
    fetch('/report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ page: 'monad-pq-browser-bench', error: String(e), results: [] }),
    });
  }
});
