# Changelog

## Unreleased

- Separate core primitives from application code. The Rescue-24 withdrawal verifier, its encoder and profile move from `src/stark/` and `profiles/` to `examples/rescue24-withdraw/`, unchanged (same AIR digest, `configHash` and gas).
- Add `PublicInputs` (`src/stark/`) for canonical digest, limb and address encodings, and `monad_pq_prover::encoding`.
- Rust: `rescue24::compress` and `compress_with_hints` take an application-chosen `u32` domain tag. The withdrawal witness, prover and `Domain` move to `monad_pq_prover::examples::rescue24_withdraw`.

## v0.1.0

- Package the Keccak-256 HidingFri PCS and uni-STARK verifiers, the hinted Rescue-24 sponge, and the pinned Rescue-24 withdrawal reference profile.
- Expose Solidity public-input and batch-hint helpers, plus the Rust witness, prover, digest, and hint APIs.
- Pin the consumer install, AIR and configuration identifiers, and application wire formats. CI verifies a Rust consumer proof through an independently installed Foundry project.

The reference withdrawal profile supports 60-bit amounts. A MON pool can choose gwei as its fixed accounting unit and convert at the custody boundary. Pools with wider amounts, association-set proofs, or relayer context need a dedicated withdrawal profile.
