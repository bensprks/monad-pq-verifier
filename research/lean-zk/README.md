# Experiment 12: LeanZK

Research code and raw results behind [`docs/LEANZK.md`](../../docs/LEANZK.md): a proxy-AIR
prover that runs Plonky3 uni-stark under `HidingFriPcs` and under the LeanZK layout, the proof
size model and frontier sweep, and the scripts that measured real proofs (size, prover time,
memory, Monad gas).

| Path | What it is |
|---|---|
| `prover/` | `lean-fri`: proves a shape-equivalent proxy AIR under either layout, counts proof bytes, runs tamper checks (`lean-prove`), and solves proven query counts with Plonky3's report (`queries`). |
| `lean_model.py` | Size model, layouts per variant, fitted prover cost model, budgets, sweep and frontier selection. |
| `model10.py` | Experiment 10's model (designs, multiproof sizes, gas estimate), unchanged. |
| `fit.py` | Fits the prover time and memory model to real proofs and checks it on others. |
| `measure.py` | Proves the frontier's picks natively or as wasm32, checks size against the model. |
| `bench_gas.py` | Exports production-shaped openings with this repo's exporter and measures them on `anvil --network monad`. |
| `wasm/run.js` | Runs the wasm32-wasip1 build under Node's WASI (V8, the engine Chromium uses). |
| `report.py` | Prints the result tables in `docs/LEANZK.md` from the raw results. |
| `results/` | Raw outputs: `lean_model.json` (frontier), `tables.md`, `measure.json`, `wasm.json`, `gas.json`, `gas_same_config.json`, and the calibration runs. |

## Reproduce

Needs Rust (the toolchain in `prover/rust-toolchain.toml`), Python 3.11, Foundry 1.9.0 and
Node 22. Everything except the gas bench is CPU-heavy: the sweep solves about 370k query
counts.

```bash
(cd prover && cargo build --release)
LEAN_FRI=prover/target/release/lean-fri python3 lean_model.py sweep
python3 lean_model.py tables > results/tables.md
LEAN_FRI=prover/target/release/lean-fri python3 measure.py --proofs 2 --threads 8,1 --out results/measure.json
```

WASM time and memory (one thread, serial build):

```bash
(cd prover && RUSTFLAGS="-C link-arg=-zstack-size=8388608" cargo build --release --no-default-features --target wasm32-wasip1)
printf '#!/bin/sh\nexec node --no-warnings %s/wasm/run.js %s/prover/target/wasm32-wasip1/release/lean-fri.wasm "$@"\n' "$PWD" "$PWD" > lean-fri-wasm
chmod +x lean-fri-wasm
LEAN_FRI=./lean-fri-wasm python3 measure.py --proofs 1 --threads 1 --out results/wasm.json
python3 fit.py results/calibration_native.json results/calibration_wasm.json --check results/measure.json results/wasm.json
```

Gas, from the repository root after `forge build` and `cd prover && cargo build --release`:

```bash
python3 research/lean-zk/bench_gas.py . research/lean-zk/results/lean_model.json research/lean-zk/results/gas
SAME_CONFIG_D25=1 ONLY=d25-same BUDGETS=cheapest_avg_15s \
  python3 research/lean-zk/bench_gas.py . research/lean-zk/results/lean_model.json research/lean-zk/results/gas-same
python3 research/lean-zk/report.py
```

`results/gas.json` and `results/gas_same_config.json` are the two runs' `gas.json`.

## Method notes

- **Proxy AIR.** Proof size and prover work depend on the AIR's shape (height, width,
  constraint degree and count, lookup columns), not on what it computes. The proxy has the
  shape of each design in experiment 10.
- **Grinding.** Measured runs grind 1 bit at every site: proof size does not depend on it,
  and grinding time is projected from measured browser hash rates (experiment 03).
- **Average device.** Single-thread WASM about as fast as an M3 Max core (the V8 fit's
  per-element cost matches experiment 04's M3 Max Chromium figure), and 2.8× from threads for
  proving and grinding, the low end of experiment 03's measured 8-thread speedup.
- **Memory.** Native peak RSS matched wasm32 linear memory under V8 to within 1%. The cap is
  4 GiB, the wasm32 limit, less the fit's worst error.
- **Machine.** AMD EPYC 4584PX (Zen 4), 8 threads in a container capped at 8 CPUs.
