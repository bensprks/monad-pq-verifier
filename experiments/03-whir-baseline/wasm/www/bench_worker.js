// One task in a fresh WebAssembly instance: a proving configuration or a grinding series.
// For the threaded build this worker also owns the rayon pool (nested workers), since the
// page's main thread may not block on Atomics.wait.
import { runGrind, runProve } from '../bench_core.mjs';

self.onmessage = async ({ data }) => {
  if (data?.type) return; // wasm-bindgen-rayon's own messages
  try {
    const pkg = await import(`../pkg/${data.variant}/whir_wasm.js`);
    await pkg.default();
    if (data.variant === 'mt') await pkg.initThreadPool(data.threads);
    const out = data.task === 'prove' ? runProve(pkg, data) : runGrind(pkg, { bits: data.bits, reps: data.greps });
    out.rayon_threads = pkg.rayon_threads();
    out.build_info = JSON.parse(pkg.build_info());
    postMessage({ ok: true, out });
  } catch (e) {
    postMessage({ ok: false, error: String(e?.stack ?? e) });
  }
};
