# Repository Constraints & Engineering Guide

This repository (`monad-pq-verifier`) is a minimal, `forge install`-able, post-quantum, full-zero-knowledge STARK verifier reference for Monad.

Mechanical guardrails live in code and CI (`scripts/check_repo.py`, `scripts/bench_fixtures.py`, `foundry.toml`, `.github/workflows/ci.yml`). This file records only the hard invariants and judgment rules that cannot be fully enforced by static checks.

## Hard Cryptographic Invariants

1. **Proven soundness only.** All security parameters must come from proven bounds in the Johnson / unique-decoding regime (`p3-security`, `DKT26`, `BCHKS25`, `BCGM26`). Never use conjectured capacity bounds or ethSTARK heuristics.
2. **Standard 32-byte Keccak-256 only.** Do not introduce truncated Merkle digests (evaluated and rejected in Experiment 12), elliptic curves (BN254/BN256, BLS12-381), pairings, trusted setups, or algebraic hashes (Poseidon2) in long-lived on-chain state.
3. **Zero-knowledge honesty.** Never advertise an unreviewed ZK construction (such as LeanZK's STARK-side masking) as production-ready statistical ZK. Production privacy claims require a complete formal HVZK simulator proof and external cryptographic review.
4. **Canonical encodings & exact framing.** Every 4-byte field element, Merkle row element, and PoW witness must enforce `< P`. Zero-budget PoW witnesses must be `0`. Calldata proof length must be checked exactly (no trailing bytes).
5. **PCS-modular & monolithic on Monad.** Keep polynomial opening verification (`IPcsVerifier`) decoupled from application constraints (`IStarkVerifier`) for `leanPCS` (EIP-8288) alignment. Keep the verifier monolithic (single contract `< 128 KiB`, zero `SLOAD`s in hot loops, no `DELEGATECALL`).

## Benchmarking & Reporting Discipline

- **Do not silently relax criteria.** The client-side target is ≤10 s in a desktop browser (Web Workers + WASM SIMD). If an experiment sweeps a relaxed cap (e.g., 15 s), state the relaxation explicitly.
- **Be honest about mobile RAM.** Peak WASM memory `> 1 GiB` is desktop-only (mobile Safari and Chrome terminate tabs well below wasm32's 4 GiB cap). Do not claim mobile compatibility for 2–4 GiB provers.
- **Separate measured from projected.** Always label extrapolated figures (e.g., projected PoW grinding, projected recursive aggregation per-user gas/bytes) explicitly as projections—never mix them unlabeled with measured results.
- **Measure real Monad gas.** Use `scripts/monad_bench.py` on `anvil --network monad`, reporting max charged gas (`gas_limit` billing), multi-proof gas spread, and mutation rejection rates.

## Code & Repo Hygiene

- **Keep `main` lightweight for `forge install`.** Heavy experiment sweeps, duplicate crates, and large raw JSON dumps belong in the `research-archive` git tag/branch, not on `main`.
- **Make invalid states unrepresentable.** Prefer closed types (`enum`), immutable pinning, and deterministic CI checks over adding more prose rules here.
- **Comments:** Avoid filler comments, but preserve concise cryptographic and Yul invariant comments (field constants, Montgomery conventions, error selectors, hiding bounds).
- **Security review bar:** Never treat `src/` verifier code or ZK/soundness arguments as auto-mergeable. Changes to `src/` require differential tests against Plonky3, structured mutation tests, and careful review.
- **License:** Plain MIT (`SPDX-License-Identifier: MIT`); no liability disclaimer prose in `README.md`.

## Local Verification Commands

Run before pushing:

```bash
forge fmt --check
forge build --deny warnings --sizes
forge test -vv
python3 -I scripts/check_repo.py --selftest --check-sizes
python3 -I scripts/monad_bench.py --selftest
python3 -I scripts/bench_fixtures.py
```

When running Rust commands in `prover/`, invoke `cargo` with working directory `prover/` so `prover/rust-toolchain.toml` is picked up.
