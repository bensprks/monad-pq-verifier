# Changelog

## Unreleased

- Enforce single-use private openings on `StreamHidingFriPcs`, bind blowup and random-column configuration on `StreamHidingData`, and redact `StreamData` debug output.
- Add `database_game_estimate` for multi-target QROM budget accounting and `docs/ASSURANCE.md` documenting open extraction and simulator obligations.
- Replace the unsuffixed example `prove_withdrawal` helper with explicit `prove_withdrawal_100` and `prove_withdrawal_128`.
- Harden Halmos (`scripts/check_halmos.py`) and Monad mutation tooling (`scripts/monad_bench.py`), and expand grouping and SWAR symbolic checks.


## v0.3.0

v0.3.0 upgrades Merkle leaf salts to 248 bits (`SALT_ELEMS = 8`), adds explicit concrete CMS19 QROM soundness and salt HVZK helpers, and ships the pinned 128-bit classical / 64.46-bit concrete QROM `Rescue24Withdraw128Verifier`. The proof format and every `configHash` change (`CONFIG_DOMAIN` v3).

- Upgrade Merkle leaf salts in `HidingFriCore` and `monad-pq-prover` from 5 → **8 KoalaBear elements** (`SALT_ELEMS = 8`, 248 bits / 32 bytes per leaf), lifting the QROM salt HVZK distinguishing floor from `~2^66` to `> 2^112` quantum queries; bump `UniStarkVerifier` `CONFIG_DOMAIN` and `AUX_DOMAIN` to `v3`.
- Add concrete CMS19 Theorem 8.6 / §8.5.1 QROM soundness (`rbr_soundness_bits`, `qrom_soundness_bits`) and salt HVZK (`qrom_salt_hvzk_bits`) helpers to `monad_pq_prover::stark_gen`.
- Add the pinned **128-bit classical / 64.46-bit concrete CMS19 QROM** reference withdrawal verifier `Rescue24Withdraw128Verifier` (`examples/rescue24-withdraw/profile-128.json`, `prove_withdrawal_128`, 59.5 KB / 3.32M Monad gas / 3.57 s browser; `b = 10` variant 1.23 s / 75 MiB).
- Document Experiment 26 (`docs/RESEARCH.md` §19): primary-source audit of BEEP (ePrint 2026/2930) and Affine Combiners (ePrint 2026/2863), concrete CMS19 QROM soundness, and why `SALT_ELEMS = 8` + `ood_pow = 0` + `f = 64` on stock `HidingFriPcs` beats both on Monad gas and complexity.

## v0.2.0

v0.2.0 adds SHA-256 and RSA-2048 chips for DKIM email statements, a STARK challenge phase, cheaper openings and a streaming prover. The proof format and every `configHash` change (`CONFIG_DOMAIN` v2).

- Group DEEP quotient terms by distinct opening point in `HidingFriCore`; no proof-format change.
- Optional challenge (aux) phase for uni-STARK AIRs: the `UniStarkVerifier` hook `_challengeValues` (pure, public inputs only, canonical outputs) and `AuxAir` in the Rust prover.
- Commit the quotient chunks and the ZK randomizer as one `HidingFriPcs` matrix; `CONFIG_DOMAIN` v2. Fixtures are raw `.bin`.
- `ConstraintProgram` v2 bytecode verifier mode (fused `LIN`, validated bytecode tied to the trace width) and `BasePolyEval` (periodic columns evaluated by Horner, baby-step tables or sparse Lagrange, chosen by cost). Aux soundness is charged over the list-decoding list.
- `KoalaBear5.mul`: an even/odd 96-bit kernel with 9 `MUL`s, with Halmos lane-exactness proofs.
- Narrow serialized SHA-256 chip (`monad_pq_prover::sha256`) and a `sha256` test AIR with public limbs checked below 2^16.
- RSA-2048 chip (`monad_pq_prover::rsa2048`), a test AIR, fallible `AuxAir::challenge_values`, and the `air_check` row-level constraint checker.
- The aux-STARK prover streams by default: byte-identical proofs with ~25x less memory. Adds a headless-Chromium proving benchmark in CI.
- Size budgets in `scripts/check_repo.py`: `src/` and `prover/src/` <= 512 KiB each, `test/fixtures/` <= 1 MiB, each example <= 256 KiB, any file <= 256 KiB, the repository <= 3 MiB.

- Separate core primitives from `examples/rescue24-withdraw/` (same AIR digest, `configHash`, gas); extract `Rescue24AirEval` (`src/hash/`), remove app `DOMAIN_*` constants from `Rescue24HintedSwar`, add `compressAtInto` scratch reuse, and add `PublicInputs` (`writeDigest`, `reduce`, `writeLimbs`, `writeAddress`).
- Rust library API: expose `stark_gen` (`Args`, `Randomness`, `run`, `export_proof`, `proven_security`, `closed_form_quotient`, `PLONKY3_REV`), `codegen`, `sponge`, `stark_wire::encode_stark_proof_bytes`, `encoding` (`encode_address`, `encode_limbs`, `reduce_word`), and `rescue24` AIR helpers/constants (`DomainTag`, `T`, `ROUNDS`, `BETA`, `P_U32`, `Consts`, `consts`, `states`, `sponge_input`, `RESCUE_TEST_VECTOR`), keeping `wasm32-unknown-unknown` support.
- Rust: `rescue24::compress`, `compress_with_hints`, and `sponge_input` take a checked canonical `DomainTag` (`< P`) matching Solidity; withdrawal witness/prover/`Domain` move to `monad_pq_prover::examples::rescue24_withdraw`.
- Halmos: add symbolic proofs for Rescue-24 SWAR hint canonicality, `PublicInputs.reduce`, 2x30-bit limb injectivity, `KoalaBear5.subBase`/`mulBase`, and `KoalaBear5.mul` `BIAS` non-underflow.

## v0.1.0

- Package the Keccak-256 HidingFri PCS and uni-STARK verifiers, the hinted Rescue-24 sponge, and the pinned Rescue-24 withdrawal reference profile.
- Expose Solidity public-input and batch-hint helpers, plus the Rust witness, prover, digest, and hint APIs.
- Pin the consumer install, AIR and configuration identifiers, and application wire formats. CI verifies a Rust consumer proof through an independently installed Foundry project.

The reference withdrawal profile supports 60-bit amounts. A MON pool can choose gwei as its fixed accounting unit and convert at the custody boundary. Pools with wider amounts, association-set proofs, or relayer context need a dedicated withdrawal profile.
