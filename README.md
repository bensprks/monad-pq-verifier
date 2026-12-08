# monad-pq-verifier

A transparent, post-quantum, full-zero-knowledge STARK verifier architecture optimized for **Monad**—built around **Plonky3 Hiding FRI**, **KoalaBear⁵** (`F_p[X] / (X^5 + X^2 - 1)`), and **Keccak-256** commitments, with zero pairings and zero elliptic curves in the proof path.

Designed as a clean, `forge install`-able reference for Monad applications (starting with **Quantum Pools** and **Community Passport**) that need client-side proving and practical on-chain verification without BN254/BN256, BLS12-381, or Poseidon2 state assumptions.

> **Status:** `KoalaBear⁵` field and interfaces, and `HidingFriVerifier`, the Plonky3 FRI opening verifier for Monad, with differential tests against Plonky3 proofs. The verifier supports `HidingFriPcs` and the leaner LeanZK layout ([`docs/LEANZK.md`](docs/LEANZK.md)), with 32-byte or 25-byte Keccak-256 Merkle digests. The STARK constraint verifier and narrow Keccak AIR come next. Experiments 01–11 are archived at git tag [`research-archive`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive). Experiment 12 is in [`research/lean-zk`](research/lean-zk). All twelve are summarized in [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Why This Design Won

Across 11 experiments on local Monad (`anvil --network monad`), every alternative hit a hard barrier under **proven-only soundness + full zero-knowledge + browser proving**:

| Approach | Why It Won / Lost on Monad |
|---|---|
| **Hiding FRI + `KoalaBear⁵` + Keccak-256** *(Selected)* | **Only system that clears every bar today:** full statistical ZK, proven Johnson-regime soundness at both 100 and 128 bits with one field (`KoalaBear⁵` with fold grinding), and browser WASM proving. With the LeanZK layout (experiment 12), measured PCS verification on Monad for a narrow Keccak AIR is **87–88 KB / 5.9–6.1M gas at 100 bits** (73–75 KB / 5.6–5.9M with 25-byte digests) and **112–115 KB / 7.7–8.0M gas at 128 bits**, 34–43% below `HidingFriPcs`. |
| **Hiding WHIR (`ePrint 2026/391`)** | Plain WHIR verifies cheaply (2.2–7.1M gas), but proven full ZK balloons proofs to **≥240 KB (9.6M floor)** at `2^16` and **458–563 KB** at `2^21`. |
| **Binary fields / Flock (`GF(2^192)`)** | Even with Monad memory LUTs, `GF(2^192)` mul costs 1,717–3,224 gas; Flock's verifier costs **12.1B gas** and exceeds Monad's 8 MiB memory cap; no proven ZK binary PCS exists. |
| **SmallWood+** | Linear-time `GF(2^128)` wiring evaluation costs **≥120M gas** on Monad; no public code or QROM proof. |
| **Large primes (`P191`, `BN254 Fr`) / ProveKit** | Cheap `MULMOD` (21 gas) is overwhelmed by Monad's 40 gas/byte calldata floor (957 gas to send one 24 B element). ProveKit is 39 s in WASM and not full ZK. |

See [`docs/RESEARCH.md`](docs/RESEARCH.md) for full benchmark tables, primary-source citations, and classical/QROM security assumptions.

---

## Monad-Specific Optimizations

1. **Monolithic single-contract verifier (128 KiB limit):** Exploits Monad's 128 KiB code limit (vs. 24 KiB on Ethereum) to deploy the entire verifier and precomputed domain constants in one contract—eliminating 10,100-gas cold `DELEGATECALL`s.
2. **Linear-memory scratchpads (`words / 2` up to 8 MiB):** Expanding 1 MiB costs ~16k gas on Monad (vs. ~2.2M on Ethereum), enabling flat memory staging for Merkle multiproof deduplication and FRI folding.
3. **Tuned for Monad's EIP-7623 40 gas/byte calldata floor & `gas_limit` billing:** Raw packed calldata (zero ABI padding), binary internal Merkle trees (10–15% cheaper than 4-ary due to sibling bytes), small final polynomials (`4–8`), and tightly bounded gas spread across proofs.
4. **Branchless SWAR arithmetic & strict canonical checks:** 48-bit packed `KoalaBear⁵` lanes with branchless SWAR add/sub and 8-element-per-word `x < P` checks—rejecting non-canonical field elements, non-canonical PoW witnesses, and trailing bytes.
5. **PCS-modular (`leanPCS`-aligned) interface:** `IPcsVerifier` cleanly separates polynomial opening checks from application constraints (`IStarkVerifier`), keeping the stack ready for future `leanPCS` (EIP-8288) or MIP-25 precompile upgrades.

---

## Layout

```text
src/
├── interfaces/
│   ├── IPcsVerifier.sol      # PCS-modular opening verifier interface (leanPCS-ready)
│   └── IStarkVerifier.sol    # Application-facing verifier interface
├── pcs/
│   └── HidingFriVerifier.sol # Plonky3 FRI opening verifier: HidingFriPcs or LeanZK layout, 32- or 25-byte digests
├── crypto/
│   ├── KeccakSponge.sol      # Plonky3 SerializingChallenger32 transcript over native Keccak-256
│   └── PrunedMerkle.sol      # Plonky3 pruned binary Merkle multiproofs (full or truncated Keccak-256)
└── fields/
    └── KoalaBear5.sol        # KoalaBear + quintic (X^5 + X^2 - 1) SWAR arithmetic & canonical checks
prover/                       # Plonky3 prover + flat-calldata exporter for the test fixtures and gas benches
test/
├── HidingFriVerifier.t.sol   # Differential tests against Plonky3 proofs + structured mutation rejection
├── fixtures/                 # Exported Plonky3 openings (hiding, lean, lean with 25-byte digests)
├── KoalaBear5.t.sol          # Foundry property fuzzing + surgical boundary/regression tests
└── KoalaBear5.halmos.t.sol   # Halmos symbolic proofs for canonical range checks & SWAR add/sub
scripts/
└── monad_bench.py            # Local Monad (`anvil --network monad`) gas, spread & mutation harness
research/
└── lean-zk/                  # Experiment 12: LeanZK prover, size model, measurements and raw results
docs/
├── RESEARCH.md               # Concise record of all experiments and design decisions
└── LEANZK.md                 # LeanZK layout, zero-knowledge argument, results
```

---

## Quickstart

Install into a Foundry project:

```bash
forge install bensprks/monad-pq-verifier
```

Build and run tests locally (requires [Foundry](https://book.getfoundry.sh/) ≥ 1.9.0):

```bash
forge test
```

Run the local Monad fee-model & verifier benchmark self-test:

```bash
python3 scripts/monad_bench.py --selftest
```

Optional symbolic verification with [Halmos](https://github.com/a16z/halmos):

```bash
halmos --contract KoalaBear5SymbolicTest
```

---

## License

[MIT](LICENSE)
