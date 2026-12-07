# whir-open in WebAssembly

This benchmark runs the `../prover` library, built for `wasm32-unknown-unknown`, in four environments. [`../bench.sh`](../bench.sh) drives these runners one unit at a time, alongside the native `whir-open` binary.

| environment | build | runtime |
|---|---|---|
| `wasm-node-1t` | `pkg/st` (serial) | Node, one fresh process per configuration |
| `wasm-node-Nt` | `pkg/mt` with N rayon workers | Node `worker_threads` via `node_worker_shim.mjs` |
| `wasm-chromium-1t` | `pkg/st` | headless Chrome for Testing, one fresh dedicated Worker per configuration |
| `wasm-chromium-Nt` | `pkg/mt` with N rayon workers | the same; the prover Worker starts N nested workers |

The WASM build has one instance compiled in: arity 2 with 32-byte Keccak digests (`a2d32`). The proximity parameters (`--k`, `--lir`, `--ff`, `--pow`, `--profile`) are free.

## Build

Run `./build.sh`. It needs:

- rustup toolchains `1.96.0` and `nightly-2026-03-04` (with `rust-src`);
- the `wasm32-unknown-unknown` target;
- `wasm-bindgen` CLI 0.2.130, which must equal the crate's `wasm-bindgen = "=0.2.130"`.

It uses its own `target/` and writes two packages:

- `pkg/st`, the serial build:
  - stable 1.96.0, `-C target-feature=+simd128`;
  - `whir-open` without its `parallel` feature.
- `pkg/mt`, the threaded build:
  - `+nightly-2026-03-04 --features threads -Z build-std=panic_abort,std`;
  - `-C target-feature=+atomics,+bulk-memory,+mutable-globals,+simd128`;
  - shared imported memory with a 4 GiB maximum: `-C link-arg=--shared-memory -C link-arg=--import-memory -C link-arg=--max-memory=4294967296`, plus the `__wasm_init_tls`/`__tls_*` exports;
  - wasm-bindgen-rayon 1.3.0. The worker's bundler-only `import('../../..')` is rewritten to the generated module.

Both are bound with `wasm-bindgen --target web --remove-name-section`. `+simd128` turns on Plonky3's wasm32 SIMD Keccak kernel. The release profile matches the prover's: opt-level 3, thin LTO, 1 codegen unit.

The runners load `pkg/` and never build.

## What is timed

- **`prove_ms` (WASM)** is commit + open, the work from witness to proof (`a2d32::prove_witness`). It includes every proof-of-work grind the configuration's `--pow` asks for.
  - Witness generation is **not** included; it is reported separately as `witness_ms`.
  - Configuration search, DFT setup and module instantiation are done once and are not timed.
  - Timing is in-module, with `performance.now()`.
- **Per configuration:**
  - The configuration gets a fresh WASM instance.
  - One warm-up proof with seed 1 comes first. It is checked with Plonky3's verifier, and a rejection is an error. Its time, postcard size and Keccak fingerprint are kept under `warmup`.
  - Then come `--reps` timed proofs, with seeds 2, 3, …. Seeds are fixed, so every environment proves the same witnesses and does the same grinding.
  - `memory_bytes` is the linear-memory size after the runs. Wasm memory never shrinks, so this is the high-water mark.
  - Each row also records the host's load average and the start time.
- **Grinding (WASM):**
  - One untimed 20-bit search runs first.
  - Then `reps` searches run from fixed sponge states (seed 12345, rep r).
  - The witness found is the smallest passing candidate, so a search hashed `witness + 1` candidates. `hashes_per_s` and `expected_ms_per_instance = 2^bits / rate` follow from that count.
- **Native** figures cover the same commit + open, from `whir-open bench` and `whir-open grind` run by `../bench.sh`. With `--seed 1` it proves the same witnesses as the runners. Native grinding searches random sponge states and is priced at 2^bits hashes per instance on average.

## Runners

### `run_node.mjs` and `run_chromium.mjs`

```
node run_node.mjs     --variant st|mt [--threads N] --env NAME --out FILE [options]
node run_chromium.mjs --variant st|mt [--threads N] --env NAME --out FILE [options]
```

| option | default | meaning |
|---|---|---|
| `--ks`, `--lirs` | `16,18,20,22`, `2,3,4,5` | configurations: every pair is one unit |
| `--ff`, `--pow`, `--profile` | `4`, `16`, `100` | as in native `whir-open`; the row's `label` is the native label, e.g. `k22_lir2_ff4_a2_d32_pow24_p128` |
| `--reps` | `5` | timed proofs after the verified warm-up |
| `--grind` | `16:20,20:10,24:5,28:3` | grinding sizes as `bits:reps` |
| `--no-prove`, `--no-grind` | | skip either part |
| `--maxRunS` | `120` | a warm-up proof slower than this is recorded as infeasible, with no timed runs (0 disables) |
| `--slowRunS` | `30` | a warm-up proof slower than this gets at most 3 timed runs (0 disables) |
| `--resume` | | Node only: keep rows already in `--out` and run the missing ones |
| `--chrome PATH` | Playwright's Chrome for Testing | Chromium only |
| `--timeoutMin` | `20` | Chromium only: give up on one unit after this long |

One configuration:

```
node run_chromium.mjs --variant mt --threads 8 --env wasm-chromium-8t --out OUT.json \
  --ks 22 --lirs 2 --ff 4 --pow 24 --profile 128 --reps 5 --no-grind
```

One grinding size:

```
node run_node.mjs --variant st --env wasm-node-1t --out OUT.json --grind 24:5 --no-prove
```

### By hand in a browser

Run `node serve.mjs 8080`, then open `http://127.0.0.1:8080/www/index.html?variant=mt&threads=8&ks=16&lirs=2`. The query takes the options above without dashes. The server sends the COOP/COEP headers that SharedArrayBuffer needs.

## Files

- `src/lib.rs`: the WASM API: `Prover`, `grind`, `memory_bytes`, `initThreadPool`.
- `bench_core.mjs`: the measurement loop shared by Node and the browser.
- `run_node.mjs`, `node_worker_shim.mjs`, `node_common.mjs`: the Node runner.
- `run_chromium.mjs`, `serve.mjs`, `www/`: the Chromium runner and its page.
- `build.sh`: builds both packages.
