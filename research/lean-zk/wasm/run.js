// Runs a wasm32-wasip1 binary under Node's WASI (V8, the engine Chromium uses).
const { WASI } = require('node:wasi');
const fs = require('node:fs');
const [wasmPath, ...args] = process.argv.slice(2);
const wasi = new WASI({ version: 'preview1', args: ['lean-fri', ...args], env: {}, preopens: {}, returnOnExit: true });
const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
process.exitCode = wasi.start(inst);
