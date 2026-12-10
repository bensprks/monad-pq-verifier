# Changelog

## Unreleased (v0.2.0)

v0.2.0 adds DKIM email verification primitives (SHA-256, RSA-2048, header parsing), a STARK challenge phase, cheaper openings, and a hash-based signature verifier. Entries land with each change below.

- Separate core primitives from `examples/rescue24-withdraw/` (same AIR digest, `configHash`, gas); extract `Rescue24AirEval` (`src/hash/`), remove app `DOMAIN_*` constants from `Rescue24HintedSwar`, add `compressAtInto` scratch reuse, and add `PublicInputs` (`writeDigest`, `reduce`, `writeLimbs`, `writeAddress`).
- Rust library API: expose `stark_gen` (`Args`, `Randomness`, `run`, `export_proof`, `proven_security`, `closed_form_quotient`, `PLONKY3_REV`), `codegen`, `sponge`, `stark_wire::encode_stark_proof_bytes`, `encoding` (`encode_address`, `encode_limbs`, `reduce_word`), and `rescue24` AIR helpers/constants (`DomainTag`, `T`, `ROUNDS`, `BETA`, `P_U32`, `Consts`, `consts`, `states`, `sponge_input`, `RESCUE_TEST_VECTOR`), keeping `wasm32-unknown-unknown` support.
- Rust: `rescue24::compress`, `compress_with_hints`, and `sponge_input` take a checked canonical `DomainTag` (`< P`) matching Solidity; withdrawal witness/prover/`Domain` move to `monad_pq_prover::examples::rescue24_withdraw`.
- Halmos: add symbolic proofs for Rescue-24 SWAR hint canonicality, `PublicInputs.reduce`, 2x30-bit limb injectivity, `KoalaBear5.subBase`/`mulBase`, and `KoalaBear5.mul` `BIAS` non-underflow.

## v0.1.0

- Package the Keccak-256 HidingFri PCS and uni-STARK verifiers, the hinted Rescue-24 sponge, and the pinned Rescue-24 withdrawal reference profile.
- Expose Solidity public-input and batch-hint helpers, plus the Rust witness, prover, digest, and hint APIs.
- Pin the consumer install, AIR and configuration identifiers, and application wire formats. CI verifies a Rust consumer proof through an independently installed Foundry project.

The reference withdrawal profile supports 60-bit amounts. A MON pool can choose gwei as its fixed accounting unit and convert at the custody boundary. Pools with wider amounts, association-set proofs, or relayer context need a dedicated withdrawal profile.
