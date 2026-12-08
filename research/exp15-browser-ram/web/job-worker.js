// Runs one benchmark job in a fresh wasm instance, then the page terminates this worker.
//
// Message in:  { kind: 'prove' | 'grind', job, threads, maxMemoryBytes }
// Message out: { ok, outcome?, error?, build, threads, memoryBytes, maxMemoryBytes, initMs }

const PAGE = 65536;

async function sharedMemory(maxBytes) {
  // The threaded module imports a shared memory; read its declared limits from the glue code.
  const glue = await fetch(new URL('./pkg-mt/exp15.js', import.meta.url)).then((r) => r.text());
  const m = glue.match(/initial:(\d+),maximum:(\d+),shared:true/);
  const initial = m ? Number(m[1]) : 257;
  const declaredMax = m ? Number(m[2]) : 65536;
  // Some browsers refuse a large shared reservation; halve until one is granted.
  let pages = Math.min(declaredMax, Math.floor(maxBytes / PAGE));
  const refused = [];
  while (pages >= initial) {
    try {
      return { memory: new WebAssembly.Memory({ initial, maximum: pages, shared: true }), refused, grantedBytes: pages * PAGE };
    } catch (e) {
      refused.push({ maximumBytes: pages * PAGE, error: String(e) });
      pages = Math.floor(pages / 2);
    }
  }
  throw new Error('no shared memory could be reserved: ' + JSON.stringify(refused));
}

self.onmessage = async ({ data }) => {
  const { kind, job, threads, maxMemoryBytes } = data;
  const threaded = self.crossOriginIsolated === true && typeof SharedArrayBuffer === 'function';
  const build = threaded ? 'mt' : 'st';
  let pkg = null;
  let memory = null;
  let refused = [];
  let grantedBytes = null;
  const memoryBytes = () => {
    try {
      return memory ? memory.buffer.byteLength : pkg ? pkg.memory_bytes() : null;
    } catch {
      return null;
    }
  };
  const reply = (extra) =>
    postMessage({
      build,
      threads: threaded ? threads : 1,
      memoryBytes: memoryBytes(),
      maxMemoryBytes: grantedBytes,
      refusedReservations: refused,
      ...extra,
    });
  try {
    const t0 = performance.now();
    pkg = await import(`./pkg-${build}/exp15.js`);
    const module_or_path = new URL(`./pkg-${build}/exp15_bg.wasm`, import.meta.url);
    if (threaded) {
      ({ memory, refused, grantedBytes } = await sharedMemory(maxMemoryBytes));
      await pkg.default({ module_or_path, memory });
      await pkg.initThreadPool(threads);
    } else {
      await pkg.default({ module_or_path });
    }
    pkg.install_panic_hook();
    const initMs = performance.now() - t0;
    const out = kind === 'grind' ? pkg.run_grind(JSON.stringify(job)) : pkg.run_job(JSON.stringify(job));
    reply({ ok: true, outcome: JSON.parse(out), initMs, poolThreads: pkg.pool_threads() });
  } catch (e) {
    reply({ ok: false, error: String(e && e.stack ? e.stack : e) });
  }
};
