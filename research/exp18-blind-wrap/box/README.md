# Box harness (Experiment 18)

- `counting.rs`: a counting Keccak-256 for Plonky3. In a copy of Experiment 13's prover
  (`research/exp13-keccak-air/prover` at `6d02393`), `config.rs` swaps `Keccak256Hash` for
  `Counting<LEAF>` (in `SerializingHasher`), `Counting<COMPRESS>` (in
  `CompressionFunctionFromHasher`) and `Counting<CHALLENGER>` (in `HashChallenger`); the counters
  are reset after proving and read after `p3_uni_stark::verify`, giving the Keccak-f permutations
  the Layer-1 verifier runs, by category.
- `run_box.sh`: the measurement steps, run on the box only.
