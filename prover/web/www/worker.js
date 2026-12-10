// Proves one job in a fresh wasm instance; the page terminates this worker afterwards, so the
// instance's linear memory, which only grows, ends at the job's peak.
//
// In:  { job, threads }
// Out: { ok, result?, error?, build, threads, initMs, memoryBytes }

self.onmessage = async ({ data }) => {
  const { job, threads } = data;
  const threaded = self.crossOriginIsolated === true && typeof SharedArrayBuffer === 'function';
  const build = threaded ? 'mt' : 'st';
  let pkg = null;
  const memoryBytes = () => {
    try {
      return pkg ? pkg.memory_bytes() : null;
    } catch {
      return null;
    }
  };
  try {
    const t0 = performance.now();
    pkg = await import(`./pkg/${build}/monad_pq_web.js`);
    await pkg.default({ module_or_path: new URL(`./pkg/${build}/monad_pq_web_bg.wasm`, import.meta.url) });
    if (threaded) await pkg.initThreadPool(threads);
    pkg.install_panic_hook();
    const t1 = performance.now();
    const result = JSON.parse(pkg.prove(JSON.stringify(job)));
    postMessage({
      ok: true,
      result,
      build,
      threads: threaded ? pkg.pool_threads() : 1,
      initMs: t1 - t0,
      memoryBytes: memoryBytes(),
    });
  } catch (e) {
    postMessage({ ok: false, error: String(e && e.stack ? e.stack : e), build, memoryBytes: memoryBytes() });
  }
};
