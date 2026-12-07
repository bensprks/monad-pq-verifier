# Claims ledger

Every external figure an experiment relies on, with its primary source and status. The first entries came from an unpublished survey of transparent proof systems that motivated this repository. Its figures were not measured, so each one is checked here against primary sources before anything relies on it.

**Status:**
- **verified**: the source says it.
- **partly**: the source says something close; the real figure is given.
- **refuted**: the source contradicts it.
- **unsourced**: no primary source was found.
- **measured**: reproduced here; links the experiment.

First checked 2026-12-07 by reading the sources: repositories, ePrint abstracts, EIPs, MIPs, Monad docs, and the `category-labs/monad` client at `616b743` and `category-labs/monad-bft`.

## Proof systems and verifiers

| Claim | Status | What the source says | Source |
|---|---|---|---|
| Standalone 2^22 KoalaBear-quintic WHIR verifies for 2.97M gas (2.08M execution), 54.7 KB, 35.7 KB code | verified, but not on Monad | 2,972,399 tx gas; 2,081,471 execution; 54,660 B calldata; 35,671 B runtime. Measured on anvil with Prague rules. "pow28" is a label; per-round grinding is 22–27 bits. | [ethereum/sol-whir-p3](https://github.com/ethereum/sol-whir-p3) |
| That verifier masks Merkle digests to ~80 bits | verified | `EFFECTIVE_DIGEST_BYTES = 20` (160-bit digests), `merkle_security_bits: 80`. It fails both of our profiles until re-measured with 32-byte digests. | sol-whir-p3 `src/merkle/MerkleVerifier.sol` and its generated config |
| `MaskPacking::AllFreeBasis` cuts proof size 16.9% | partly | The figure is from `ethereum/spartan-whir`, not the Solidity verifier. The compact full-ZK Spartan proof is still 1,838,906 bytes. | [ethereum/spartan-whir](https://github.com/ethereum/spartan-whir) |
| spartan-whir has a Keccak engine, Poseidon-only full ZK, a Spartan-LC/stacked-commitment path | partly | **Keccak engine:** yes. **Full ZK:** Poseidon1/2 only. **SPARK:** implemented. **Spartan-LC:** "deferred". **Stacked commitment:** not found. **Field:** KoalaBear quartic/quintic. **Solidity verifier for full Spartan:** "on hold". **Default security setting:** `CapacityBound` (a disproven conjecture; examples use `JohnsonBound`). | spartan-whir `SPARTAN_LC_UPGRADE_PLAN.md`, `src/security.rs` |
| Plonky3 merged HVZK WHIR (PR #1590); ePrint 2026/391 | partly | #1590 is a tracking issue, closed 2026-06-09 by PR #1767 (series #1601, #1605, #1732, #1740). 2026/391 (Chiesa–Fenzi–Weissenberg) claims "negligible overhead". | [Plonky3#1590](https://github.com/Plonky3/Plonky3/issues/1590), [ePrint 2026/391](https://eprint.iacr.org/2026/391) |
| reilabs/keccacheck: Keccak GKR over a prime field | verified, with detail | GKR for Keccak over BN254's scalar field with WHIR, then wrapped in a Groth16 proof. 1,024 Keccak-f in 5.3 s on an M3 Max; 368 KiB inner proof. | [reilabs/keccacheck](https://github.com/reilabs/keccacheck) |
| SmallWood+: 18 KB for 1 Keccak, 63.1 KB for 100; split variant in 2026/2961 | partly | The abstract says 18 KB and 63 KB. 2026/2961 is an ML-DSA credentials paper that separates binary and prime-field work. No public SmallWood+ code was found. | [ePrint 2026/2880](https://eprint.iacr.org/2026/2880), [2026/2961](https://eprint.iacr.org/2026/2961) |
| BinarySpartan: 2 KiB SHA-256 in 6.2 ms, 4.2× faster than Flock | verified | As stated; also 287k Keccak-f/s. | [ePrint 2026/1656](https://eprint.iacr.org/2026/1656) |
| Flock: 30.7k Keccak/s on one core (a review later attributed this to a Succinct launch post of about 2026-06-25, M4 Max, 252k/s multi-core) | unsourced | No such post was found (succinct.xyz/blog returns 404), and Flock's README and `benchmarks/BENCHMARKS.md` give no Keccak-f figure. They give SHA-256 and BLAKE3 proving throughput only: on an M4 Max, SHA-256 is 58.2k hashes/s on one thread and 497.9k on ten. Quantum Pools PR #1 measured 128 permutations in 0.40 s in a browser. Flock has no ZK and no Solidity verifier. | [succinctlabs/flock](https://github.com/succinctlabs/flock) |
| Binius64 Solidity verifier: 387 KB proof, 2.48 billion gas | verified | 2,478,522,559 gas, 232 queries, anvil with the EIP-7825 cap lifted. | [hooperben/binius-solidity-verifier](https://github.com/hooperben/binius-solidity-verifier) |
| leanVM: 125-bit ROM, 62-bit QROM, Keccak GKR, 62.6 KB terminal verifier | partly | **Security:** 125-bit ROM / 62-bit QROM, no proximity-gap conjecture. **Field:** now a 128-bit binary field. **Terminal verifier:** lives in sol-whir-p3, not leanVM: 62,623 B runtime, 10,666,368 tx gas, 99,044 B calldata. | [leanEthereum/leanVM](https://github.com/leanEthereum/leanVM), sol-whir-p3 README |
| ProveKit: Noir → R1CS → Spartan–WHIR; fits the 4 GB laptop budget | partly | **Field:** BN254 scalar field. **Hash:** selectable, default Skyscraper, Keccak available. **ZK:** hiding witness commitment. **Memory:** mmap allocator. **On chain:** only through a gnark Groth16 wrapper, which is not post-quantum. **WASM:** cross-verification noted as failing. **Benchmarks:** none published. | [worldfnd/provekit](https://github.com/worldfnd/provekit) |
| Stwo Solidity verifier: ~20M gas for a 46-column withdrawal | partly, not comparable | UPD's Circle-STARK verifier docs give "~20M" for a 46-column withdrawal. Their own test logs 17,183,996 gas. The parameters are toy ones: 64 rows, blowup 2, 3 FRI queries, 10 bits of grinding. That is far below 100 bits of soundness, and the stated ~100 bits is conjectured. A verifier at our profiles would cost far more. | [upd.io Circle-STARK verifier](https://upd.io/docs/privacy/circle-stark-verifier) |
| An extension-field MAC precompile cuts WHIR verification ~23% (~1.32M gas) | partly | 5,646,080 → 4,328,805 gas, but for all experimental extension-field precompiles together, against an older software baseline. Only EXT8_MUL and EXT8_SQUARE beat software after call overhead. EIP-7885 (NTT) is a draft. | [ethresear.ch post](https://ethresear.ch/t/evm-verification-of-whir-over-a-31-bit-field/24902), sol-whir-p3 `docs/precompile-experiment.md` |
| Classic Spartan + SPARK lands at 155–210 KB and 10.5–13.5M gas; stacked Spartan-LC at 78–96 KB and 4.3–5.5M | unsourced | A projection in the survey; no implementation exists to measure. | — |
| A 4-ary Keccak tree hashes a node in one permutation | verified (arithmetic) | 4 × 32 B = 128 B fits Keccak-256's 136-byte rate with padding. Quantum Pools PR #1 already has a 4-ary sketch. | Keccak spec; quantum-pools PR #1 |
| Plonky3 has multi-table STARK, GKR, WHIR and Flock crates | verified | Plonky3's top level includes `multi-stark`, `gkr`, `whir`, `flock`, `zk-codes`, `sumcheck`, `keccak-air` and `binary-pcs`. | [Plonky3/Plonky3](https://github.com/Plonky3/Plonky3) |
| At 128 proven bits, KoalaBear degree 5 (155 bits) and Goldilocks degree 2 (128 bits) fall short, while degree 6 or 8, Goldilocks degree 3, or a ~192-bit prime suffice | to verify | From a review of #1. The loss grows with domain size, so a ~192-bit prime may be borderline at 2^24. Experiment 02 computes it. | — |

## Security

| Claim | Status | What the source says | Source |
|---|---|---|---|
| The Reed–Solomon proximity-gap conjecture up to capacity is disproven | verified | Crites & Stewart show the correlated-agreement, WHIR mutual-correlated-agreement and DEEP-FRI up-to-capacity conjectures false. Follow-ups: ePrint 2026/782, arXiv 2604.09724. Plonky3 merged a proven Johnson-regime bound (PR #2282, 2026-09-22). | [ePrint 2025/2046](https://eprint.iacr.org/2025/2046), [Plonky3#2282](https://github.com/Plonky3/Plonky3/pull/2282) |
| The Ethereum Foundation advised treating BN254 as insecure against classical attackers (2026-12-06) | verified, no detail | The post says so and names privacy protocols. It does not discuss discrete logs, pairings or the scalar field, so using BN254's scalar field as a plain prime field (no curve operations) is neither cleared nor condemned. | [EF blog](https://blog.ethereum.org/2026/12/06/bn254-security-warning) |
| BCS transform: an attacker with t hash queries succeeds with roughly t·ε + t²/2^d classically, and t²·ε + t³/2^d in the QROM | to verify | Used in [security.md](security.md) for the Fiat–Shamir figure, and to read quantum bits as about half the classical bits, capped near d/3. Check the exact statements, with their constants, in Ben-Sasson, Chiesa & Spooner (2016) and Chiesa, Manohar & Spooner (TCC 2019) before any candidate's figure relies on them. | [ePrint 2016/116](https://eprint.iacr.org/2016/116), [ePrint 2019/834](https://eprint.iacr.org/2019/834) |

## Monad

All verified in the client source as well as the docs, and measured on anvil's `MonadTen` mode in [experiment 01](../experiments/01-monad-cost-model/), which matched the source on every row.

| Claim | Status | What the source says | Source |
|---|---|---|---|
| Monad charges the gas limit, not gas used | verified, measured | `charges_gas_limit()` from `MONAD_ONE`. Reproduced by `harness/selftest.py`. | `category/vm/evm/traits.hpp` |
| Memory expansion costs words/2, capped at 8 MB per transaction | verified, measured | MIP-3, active from `MONAD_NINE`: `memory_cost = word_count >> 1`; "8 MB transaction peak memory limit". | `category/vm/runtime/types.hpp`; [Monad opcode pricing](https://docs.monad.xyz/developer-essentials/opcode-pricing) |
| 128 KB code limit, 256 KB initcode | verified, measured | `MAX_CODE_SIZE_MONAD_TWO = 128 * 1024`, initcode twice that from `MONAD_FOUR`. A 128 KiB verifier with nonzero code deploys for 28,387,274 gas, under the 30M cap. | `category/vm/evm/traits.hpp` |
| 30M gas per transaction | verified, measured | `TFM_MAX_GAS_LIMIT = 30_000_000`. EIP-7825 (2^24) not adopted. | monad-bft `monad-eth-block-policy/src/validation.rs` |
| EIP-7623 calldata floor (10/40) applies; EIP-7976 (64/64) would raise it | verified, measured | The floor applies (selftest). MIP-15 explicitly does not adopt EIP-7976, so its higher floor does not apply to Monad today. EIP-7976 is scheduled for Ethereum's Glamsterdam. | [EIP-7976](https://eips.ethereum.org/EIPS/eip-7976), [monad-xyz/MIPs](https://github.com/monad-xyz/MIPs) |
| Precompile repricing: ecMul and ecPairing 5×, blake2f 2× | verified, measured | Pricing factors: ecrecover 2×, ecAdd 2×, ecMul 5×, ecPairing 5×, blake2f 2×, KZG point evaluation 4×. | `category/execution/monad/monad_precompiles_gas_cost_impl.cpp` |
| Cold account 10,100, cold storage 8,100 | verified, measured | `cold_account_cost() = 10000`, `cold_storage_cost() = 8000` on top of the 100 warm charge. | `category/vm/evm/traits.hpp` |
| MIP-8: storage warms in 128-slot pages | verified, measured | Final, active from `MONAD_TEN` (mainnet since 2026-09-02). A fresh SSTORE costs 27,900 on a cold page and 17,100 on a page already touched, so a fresh nullifier costs 27,900 when it lands on a cold page. | `traits.hpp`, `monad_mainnet.cpp`, MIPs repo |
| P-256 verification precompile at 0x0100 | verified, measured | EIP-7951 active from `MONAD_FOUR`; 6,900 gas. | `traits.hpp` |
| MIP-24 (SLH-DSA precompile) and MIP-25 (0x1000–0x1fff reserved for Monad precompiles) | verified, both drafts | MIP-24: SLH-DSA-SHA2-128s at 0x1002, 36,000 gas. | [monad-xyz/MIPs](https://github.com/monad-xyz/MIPs/tree/main/MIPs) |
