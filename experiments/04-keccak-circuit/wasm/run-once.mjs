// Prove keccak-xN once with a prover's WASM build, in a fresh Node process or a
// fresh headless-Chromium page, and print one JSON line.
//
//   node run-once.mjs --pkg <dir> --name <crate> --n 20 [--profile 128] [--env node|chromium]
//                     [--fn run] [--extra '[1, "batch"]']
//
// <dir> holds the `wasm-bindgen --target web` output: <crate>.js and <crate>_bg.wasm.
// The module must export `run(n: u32, profile: u32) -> String` returning the
// prover's JSON report. `--fn` calls another export with the same first two
// arguments followed by the JSON array `--extra`. Timing covers `run` only (witness generation, proving and
// any self-check the report says it includes), not compiling the module.
// Memory is the module's linear memory after the run: it only grows, so this is
// its high-water mark. Single-threaded: no worker pool is started.
import { readFileSync, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, resolve, extname } from 'node:path';
import { pathToFileURL } from 'node:url';

function arg(name, dflt) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : dflt;
}
const pkg = resolve(arg('pkg'));
const name = arg('name');
const n = Number(arg('n'));
const profile = Number(arg('profile', '128'));
const env = arg('env', 'node');
const fn = arg('fn', 'run');
const extra = JSON.parse(arg('extra', '[]'));
const callArgs = [n, profile, ...extra];
const jsFile = join(pkg, `${name}.js`);
const wasmFile = join(pkg, `${name}_bg.wasm`);
if (!existsSync(jsFile) || !existsSync(wasmFile)) throw new Error(`missing ${jsFile} or ${wasmFile}`);

async function inNode() {
  const mod = await import(pathToFileURL(jsFile).href);
  const t0 = performance.now();
  const wasm = mod.initSync({ module: readFileSync(wasmFile) });
  const t1 = performance.now();
  const text = mod[fn](...callArgs);
  const t2 = performance.now();
  return { instantiate_ms: t1 - t0, wall_ms: t2 - t1, linear_memory_bytes: wasm.memory.buffer.byteLength, text };
}

// Playwright's own pinned headless shell (playwright-core 1.64.1: build 1248,
// Chromium 156), installed by `npx playwright-core install chromium-headless-shell`.
// CHROMIUM overrides it with another executable.
function chromiumPath() {
  return process.env.CHROMIUM || undefined;
}

async function inChromium() {
  const { chromium } = await import('playwright-core');
  const types = { '.js': 'text/javascript', '.wasm': 'application/wasm', '.html': 'text/html' };
  const page = `<!doctype html><meta charset="utf-8"><script type="module">
    import init, * as mod from './${name}.js';
    const t0 = performance.now();
    const wasm = await init({ module_or_path: './${name}_bg.wasm' });
    const t1 = performance.now();
    const text = mod[${JSON.stringify(fn)}](...${JSON.stringify(callArgs)});
    const t2 = performance.now();
    window.__done = { instantiate_ms: t1 - t0, wall_ms: t2 - t1,
      linear_memory_bytes: wasm.memory.buffer.byteLength, text,
      user_agent: navigator.userAgent };
  </script>`;
  const server = createServer((req, res) => {
    const path = req.url.split('?')[0];
    if (path === '/' || path === '/index.html') {
      res.writeHead(200, { 'content-type': 'text/html' }).end(page);
      return;
    }
    const file = join(pkg, path.replace(/^\/+/, ''));
    if (!file.startsWith(pkg) || !existsSync(file)) { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'content-type': types[extname(file)] || 'application/octet-stream' }).end(readFileSync(file));
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const browser = await chromium.launch({ executablePath: chromiumPath(), headless: true });
  try {
    const tab = await browser.newPage();
    const errors = [];
    tab.on('pageerror', (e) => errors.push(String(e)));
    tab.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    await tab.goto(`http://127.0.0.1:${server.address().port}/`);
    await tab.waitForFunction(() => window.__done || null, null, { timeout: 600000, polling: 100 })
      .catch((e) => { throw new Error(`${e}\n${errors.join('\n')}`); });
    return await tab.evaluate(() => window.__done);
  } finally {
    await browser.close();
    server.close();
  }
}

const out = env === 'chromium' ? await inChromium() : await inNode();
const { text, ...rest } = out;
let report;
try { report = JSON.parse(text); } catch { report = { raw: text }; }
process.stdout.write(JSON.stringify({ env, n, profile, fn, extra, ...rest, report }) + '\n');
