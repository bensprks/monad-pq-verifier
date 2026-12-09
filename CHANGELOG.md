# Changelog

## v0.1.0

- Package the Keccak-256 HidingFri PCS and uni-STARK verifiers, the hinted Rescue-24 sponge, and the pinned Rescue-24 withdrawal reference profile.
- Expose Solidity public-input and batch-hint helpers, plus the Rust witness, prover, digest, and hint APIs.
- Pin the consumer install, AIR and configuration identifiers, and application wire formats. CI verifies a Rust consumer proof through an independently installed Foundry project.

The reference withdrawal profile supports 60-bit amounts. Pools with wider amounts, association-set proofs, or relayer context need a dedicated withdrawal profile.
