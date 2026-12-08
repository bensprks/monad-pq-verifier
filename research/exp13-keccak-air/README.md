# Experiment 13: narrow Keccak-f[1600] AIRs

Three real AIRs for 20 Keccak-f[1600] permutations over KoalaBear, at the repository's pinned
Plonky3 revision (`0d803737b681774186cd283b1fd2d8e493655c82`), proved under `HidingFriPcs`
(KoalaBear⁵, standard 32-byte Keccak-256 Merkle trees) and measured on `anvil --network monad`
with the repository's `HidingFriVerifier`. The write-up and recommendation are in
[`docs/RESEARCH.md` §7](../../docs/RESEARCH.md) on `main`.

<!-- RESULTS -->

## Designs

| Design | Arithmetization |
|---|---|
| `logup-bus` | Narrow, 16 rows per round. Lanes move between rows as 3-limb messages on one LogUp bus (`p3-lookup`, proved with `p3-batch-stark`): one more committed tree. |
| `register-file` | The same rows, columns and bitwise constraints, lookup-free: the 25 lanes and 5 column parities ride along every row in a 90-column register file; each row type reads and writes fixed slots and copies the rest. |
| `wide` | Upstream `p3-keccak-air`: one row per round, 2,633 columns. |

The narrow schedule (period 16, row type from a periodic one-hot selector):

| Row | Type | Work area (5 × 64 bits) |
|---|---|---|
| 2x | column x, part A | A'[x][0], A'[x][1], A'[x][2], C[x], C'[x] |
| 2x+1 | column x, part B | A'[x][3], A'[x][4], C[x−1], C[x+1] |
| 10+Y | plane Y | B[0][Y] … B[4][Y] |
| 15 | idle | register file: permute slots back to lane order |

Column rows check theta as `p3-keccak-air` does, with part A reading part B as the next row.
Plane rows check chi and iota. Rho and pi are wiring between the column rows' outputs and the
plane rows' inputs. Lanes are packed as limbs of 22, 21 and 21 bits, each a recomposition of
boolean columns, so every packed value is canonical. Every constraint has degree ≤ 4 (a
periodic selector counts as degree 1), which `HidingFriPcs` turns into 8 quotient chunks;
`p3-keccak-air` has degree 3, also 8 chunks. All three read only the current and next row
(2 rotations).

Not built:

- **Two-row fold of `p3-keccak-air`** (each round's row split over two rows, 1,280 columns,
  2¹⁰ rows). It keeps `p3-keccak-air`'s ~3,200 constraints, so its on-chain constraint
  evaluation would cost about what `wide`'s does (below).
- **Byte-table LogUp** (8-bit XOR/AND lookups, as zkVM Keccak chips do). About 1,000 lookups
  per round against ~320 bit columns per row here, a 2¹⁶-row preprocessed table (taller than
  the 2¹³-row trace, so the table sets the height), and one aux fraction column per few
  lookups: more cells, more aux columns and a preprocessed tree. Worse than the bit-level
  bus on every axis measured here.

## Checks

`exp13 check` (results in `results/check.jsonl`), for every design at 20 permutations:

- every committed input and output equals the reference permutation, `tiny-keccak`, and the
  Keccak team's known answers for f(0) and f(f(0));
- every constraint holds (and the LogUp bus balances);
- single-cell mutations are rejected: boolean cells flipped (so only the gated constraints can
  catch them), other cells +1, across theta, parity, C', chi, iota, round flags, registers or
  payloads, round id;
- a spliced permutation (round 12 recomputed from a state with one flipped bit) is rejected;
  for `logup-bus` every row constraint still holds and only the bus catches it.

## Method

- **Queries** come from `p3-security`'s proven report (unique decoding and Johnson-regime list
  decoding, no conjectured bounds), solved per design, profile (100 and 128 bits), grinding
  preset, log blowup 3–7, max fold arity 2/4/8 and final polynomial length 2–8. Grinding
  presets: `g26` (query 26, OOD/batch/lookup 24, fold 20 bits; Experiment 12's) and `g20`
  (20, 20, 16). The LogUp fingerprint term `ε ≤ N(W+2)/|EF|` (11 interactions per row, 7-field
  messages, 2¹³ rows) is 133.4 bits before grinding and never binds.
- **Sizes**: one real STARK proof per FRI setting (540), without grinding: the layout and the
  byte count are those of the ground proof (a PoW witness is 4 bytes either way). Every pick is
  proved again with real grinding (`results/verify.jsonl`).
- **Gas**: the repository's exporter builds a `HidingFriPcs` opening with each design's committed
  layout (randomizer, main, LogUp permutation trace, and the quotient chunks merged into one
  matrix, as Experiment 12 did) at the same FRI setting with real grinding, and
  `HidingFriVerifier` (`main`, 21,927 B) verifies it on `anvil --network monad`;
  `charged_gas_max` is the Monad charge. Settings whose opening is rejected under Monad's 30M
  per-transaction gas cap are measured again on an `anvil` without the cap (‡: unusable on
  Monad). Picks are re-measured over 5 independent openings, with 32 random calldata mutations
  of the first.
- **Picks** per design, profile and grinding preset: the gas-cheapest setting within the gas
  cap, the smallest proof, and the gas-cheapest setting whose prover fits wasm32 memory
  (native peak memory, which matched wasm32 linear memory within 1% in Experiment 12, under
  4 GiB less Experiment 12's 4.5% margin), also at each log blowup.
- **Constraint evaluation on chain** (projection; `IStarkVerifier` does not exist yet):
  `exp13 shape` counts the KoalaBear⁵ operations of each AIR's constraint DAG at the
  out-of-domain point (structural common subexpressions shared) plus folding by powers of
  alpha and, for the bus, the LogUp side; `onchain/EF5OpGas.t.sol` measures gas per operation
  against `src/fields/KoalaBear5.sol`.
- **Prover time and memory** (`timing.py`): on the benchmark host, one proof at a time under
  the host's shared timing lock, in a container limited to 4 CPUs and 8 GiB with affinity to
  4 dedicated cores (set with `taskset` inside the container: rootless podman has no cpuset
  controller). These limits mimic a 4-core, 8 GiB machine's core count and memory, not its
  per-core speed and not a phone's per-tab limits. Native: 4 threads, real grinding. wasm32:
  the `wasm32-wasip1` build with `+simd128` (Plonky3's batched Keccak-256 has a simd128 kernel;
  KoalaBear arithmetic has none at this revision) under Node 22's V8, one thread, no grinding.
  Medians of 3 runs. Settings over 4 GiB were run as wasm32 once per design, to confirm they fail.
  The browser figure is a **projection**, made as Experiment 12 made it: wasm32 time plus
  grinding at Experiment 03's measured 1-thread Chromium Keccak rate (10.3 MH/s), divided by
  2.8 (Experiment 03's worst measured multi-thread speedup). † marks configurations projected
  over the 10 s desktop target.
- **LeanZK** (reference only): at each design's `g26` gas-cheapest FRI setting, Experiment 12's
  LeanZK prover over a proxy AIR with the design's shape (width, aux columns, degree,
  constraint count) and Experiment 12's prototype verifier. Sizes and gas are representative of
  the layout; LeanZK is not production ZK (see `docs/LEANZK.md`).

Machine: AMD EPYC 4584PX (Zen 4).

## Reproduce

The drivers expect a workspace mounted at `/work` inside `docker.io/library/rust:1.96.0-bookworm`
with `CARGO_TARGET_DIR=/work/target`, Foundry 1.9.0 on `PATH` and Node 22 in `/work/node`:

| Path | Contents |
|---|---|
| `/work/src` | this directory |
| `/work/repo` | the repository at `main`, after `forge build`; its `prover/` built into `/work/target` (`monad-pq-prover`, the exporter) |
| `/work/repo12` | tag `research-archive-exp12`, after `forge build`; `prover/` and `research/lean-zk/prover` built into `/work/target12` (LeanZK reference only) |
| `/work/results` | outputs |

```bash
cd /work/src/prover && cargo build --release
rustup target add wasm32-wasip1
CARGO_TARGET_DIR=/work/target-simd RUSTFLAGS="-C link-arg=-zstack-size=8388608 -C target-feature=+simd128" \
  cargo build --release --no-default-features --target wasm32-wasip1
cd /work/src
/work/target/release/exp13 check > /work/results/check.jsonl
/work/target/release/exp13 shape > /work/results/shape.jsonl
python3 sweep.py shapes && python3 sweep.py queries && python3 sweep.py sizes
python3 sweep.py gas           # gas, gas-uncapped and verify can run as several workers at once
python3 sweep.py gas-uncapped
python3 sweep.py picks && python3 sweep.py verify && python3 sweep.py decompose && python3 sweep.py lean
python3 onchain/estimate.py /work/results/shape.jsonl /work/results/gas.jsonl > /work/results/onchain_estimate.json
```

Gas per KoalaBear⁵ operation: copy `onchain/EF5OpGas.t.sol` into the repository's `test/` and run
`forge test --match-contract EF5OpGas -vv`.

Timing runs on the host (it starts one container per proof under `/data/pq-shared/timing.lock`;
`EXP13_WORK` is the host directory mounted as `/work`), then the report reads the results:

```bash
python3 timing.py plan && python3 timing.py run && python3 timing.py summary
python3 report.py /work/results
```

## Files

| Path | Contents |
|---|---|
| `prover/src/narrow.rs` | The two narrow AIRs and their trace generation. |
| `prover/src/keccak.rs` | Reference Keccak-f[1600] with every intermediate of every round. |
| `prover/src/design.rs` | The three designs behind one interface (trace, inputs/outputs). |
| `prover/src/checks.rs` | Test vectors, constraint checks, mutations. |
| `prover/src/prove.rs`, `config.rs`, `count.rs` | Real proofs under `HidingFriPcs`, part-by-part byte counts. |
| `prover/src/security.rs` | `p3-security` reports and the query solver, with the LogUp term. |
| `prover/src/ops.rs` | Operation counts of the constraint DAG. |
| `sweep.py`, `timing.py`, `report.py` | Sweep, timing and report drivers. |
| `onchain/` | Gas per KoalaBear⁵ operation and the on-chain evaluation projection. |
| `results/exp13.json` | Summary for later FRI re-sweeps: per design shape, committed layout (`exporter_batches`), op counts, picks, matched comparison, LeanZK reference. |
| `results/grid.csv` | Every FRI setting: queries, proven bits, proof bytes, calldata, measured PCS gas, 8-core proving time without grinding. |
| `results/*.jsonl`, `*.json` | Raw outputs of each step. |
