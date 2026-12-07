// Runs the WASI build of the field benchmark under Node's WASI (preview1),
// i.e. on V8, the engine of Chrome. Usage: node run_wasi.mjs <wasm> [runs]
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const [wasmPath, runs = "7"] = process.argv.slice(2);
const env = {};
if (process.env.FIELDS) env.FIELDS = process.env.FIELDS;
const wasi = new WASI({ version: "preview1", args: ["field-kernels-native", runs], env });
const module = await WebAssembly.compile(await readFile(wasmPath));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
wasi.start(instance);
