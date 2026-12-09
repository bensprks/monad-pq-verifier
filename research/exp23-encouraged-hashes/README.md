# Experiment 23: encouraged hashes for the withdrawal statement

Can the hashes the Athena Consortium report (v1.0.1) rates "Encouraged", Rescue and BLAKE2, match or beat
Experiment 20's all-Poseidon2 withdrawal statement on proof size, Monad gas and browser prover time?
Write-up: `docs/RESEARCH.md` §17.

## Layout

- `rescue/`
  - `rescue_ref.py`: Rescue-Prime over KoalaBear, the Athena instance (α = 3, 8 rounds, t = 16 and 24,
    per-width SHAKE256 constants). Checks both report test vectors, the meet-in-the-middle round relation and the
    report's printed MDS and constant tables, and emits `rescue_consts.rs` and `rescue16.json`.
  - `withdraw.py`: the full withdrawal statement (nullifier, change note, note, leaf, 32-level path) as an AIR with
    k rounds per row, k ∈ {1, 2, 4, 8}. Builds a trace, checks every constraint on every row, checks that a
    tampered trace fails, and prints each layout's shape.
- `model/`: Experiment 20's calibrated cost model (`model.py`, `model.json`), and `layouts.py`, which prices the
  Rescue layouts with it (`layouts.jsonl`).
- `qsolve/`: Experiment 20's query solver over `p3-security` (source only).

## Running

```bash
python3 -I rescue/rescue_ref.py --report-text <athena-v1.0.1.txt> --emit-rust rescue/rescue_consts.rs --emit-json rescue/rescue16.json
python3 -I rescue/withdraw.py
(cd qsolve && cargo build --release)
QSOLVE=$PWD/qsolve/target/release/exp20-qsolve python3 -I model/layouts.py > model/layouts.jsonl
```
