// Run one job on the page's single-thread wasm build (web/pkg-st) under Node's V8, the engine
// Chromium uses, with the same command line as the native binary:
//
//     node scripts/node-st.mjs run|grind '<JSON job>'
//
// Prints the outcome as one JSON line, with `wasm_memory_bytes`: the size the instance's linear
// memory reached, which is what a browser charges the tab for.
import { readFileSync } from 'node:fs';

const pkg = new URL('../web/pkg-st/', import.meta.url);
const { initSync, install_panic_hook, run_job, run_grind, memory_bytes } = await import(new URL('exp15.js', pkg));
initSync({ module: readFileSync(new URL('exp15_bg.wasm', pkg)) });
install_panic_hook();
const [cmd, job] = process.argv.slice(2);
const out = JSON.parse(cmd === 'grind' ? run_grind(job) : run_job(job));
out.wasm_memory_bytes = memory_bytes();
out.runtime = `node ${process.version} (V8 ${process.versions.v8}), wasm32 simd128, 1 thread`;
console.log(JSON.stringify(out));
