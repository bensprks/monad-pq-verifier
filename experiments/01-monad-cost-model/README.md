# 01 · Monad cost model

**Verdict.** anvil's `MonadTen` mode matches the Monad client source on every cost a verifier depends on, so local measurements stand in for mainnet. Five Monad facts should shape the verifier:

1. **The calldata floor is the first cost a proof pays.** It is 40 gas per nonzero byte and 10 per zero byte. Standard calldata gas plus execution counts only once it exceeds the floor, so execution up to about 24 gas per proof byte costs nothing extra.
2. **Memory is almost free.** It costs half a gas per word, up to an 8 MiB cap: 1 MiB is 16k gas on Monad against 2.2M on Ethereum.
3. **Code can be up to 128 KB.** Deploying a full 128 KiB verifier costs 28.4M gas, including the calldata that carries its code. That fits in one transaction with 1.6M to spare for constructor work.
4. **Monad charges the gas limit,** so verification gas must not depend on the proof.
5. **`KECCAK256` and `MULMOD` are cheap opcodes,** while every elliptic-curve precompile costs 2–5× Ethereum.

## Question

A verifier's design rests on facts about Monad's EVM: memory pricing, the code limit, gas-limit charging, precompile repricing, storage pages and calldata pricing. Which of the commonly cited ones hold, does local tooling model them, and what do they mean for a verifier's design?

## Method

- `src/Probe.sol` reads `gas()` immediately around single operations and is called with `eth_call`.
- `probe.py` runs it on disposable `anvil --network monad` (hardfork `MonadTen`) and `anvil --hardfork osaka` nodes. It also deploys code and initcode at the size limits and submits transactions at the gas cap.
- Expected values come from the client source: `category-labs/monad` at `616b743` (2026-12-03) and `category-labs/monad-bft`. Mainnet has run `MONAD_TEN` since 2026-09-02 (`monad_mainnet.cpp`).
- `MONAD_NINE` and later build on Ethereum's Osaka rules.
- The 2026-12-07 run used Foundry 1.9.0 on an Apple M3 Max. Raw output: [`results/probe.json`](results/probe.json).

**Residuals.** Each probe includes the operand pushes between the two `gas()` reads (3 gas each). That is the constant "residual" below: 6 for memory and Keccak, 9 for `MULMOD`, 3 for account and storage access. It is the same on both networks and at every size, so each formula matches exactly.

## Results

### Calldata and charging (from `harness/selftest.py`)

| Check | Monad | Ethereum (Osaka) |
|---|---|---|
| No-op call, 100 KiB nonzero calldata | 4,117,000 gas = the EIP-7623 floor | same |
| Sender is charged, with a 10% gas-limit headroom | the limit (309,103) | gas used (281,003) |

### Memory

| Memory expanded to | Monad | Ethereum (Osaka) |
|---|---:|---:|
| 1 KiB | 24 | 98 |
| 64 KiB | 1,032 | 14,336 |
| 512 KiB | 8,200 | 573,440 |
| 1 MiB | 16,392 | 2,195,456 |
| 4 MiB | 65,544 | out of gas (needs 33.9M) |
| 8 MiB | 131,080 | out of gas |
| 8 MiB + 32 B | `MemoryLimitOOG` | out of gas |

Monad charges `words/2` (MIP-3) and caps memory at exactly 8 MiB per transaction. Ethereum charges `3·words + words²/512`.

### Opcodes

| Opcode | Cost on both networks |
|---|---|
| `KECCAK256` | 30 + 6 per word, from 32 to 4,096 bytes |
| `MULMOD`, `ADDMOD` | 8, with a full 256-bit modulus |
| `MCOPY`, `CODECOPY` | 3 + 3 per word |

### Precompiles

| Precompile | Monad | Ethereum (Osaka) | Ratio |
|---|---:|---:|---:|
| ecrecover (0x01) | 6,000 | 3,000 | 2× |
| sha256, 64 B (0x02) | 84 | 84 | 1× |
| modexp, RSA-2048, e = 65537 (0x05) | 32,768 | 32,768 | 1× |
| ecAdd (0x06) | 300 | 150 | 2× |
| ecMul (0x07) | 30,000 | 6,000 | 5× |
| ecPairing, 0 pairs (0x08) | 225,000 | 45,000 | 5× |
| ecPairing, 2 pairs (0x08) | 565,000 | 113,000 | 5× |
| blake2f, 12 rounds (0x09) | 24 | 12 | 2× |
| p256verify (0x0100) | 6,900 | 6,900 | 1× |

A `STATICCALL` to a precompile adds 128 gas around the precompile's own charge, measured against the identity precompile.

### Accounts and storage

Figures exclude the 3-gas residual.

| Access | Monad | Ethereum |
|---|---:|---:|
| Cold account | 10,100 | 2,600 |
| Cold SLOAD | 8,100 | 2,100 |
| SLOAD of a slot in a page already touched (MIP-8) | 100 | 2,100 |
| Fresh SSTORE (zero to nonzero), cold page | 27,900 | 22,100 |
| Fresh SSTORE, page already touched | 17,100 | 22,100 |

### Limits

| Limit | Result on Monad |
|---|---|
| 24,577 B runtime (one byte over Ethereum's limit) | deploys |
| 131,072 B runtime (128 KiB), zero bytes returned from memory | deploys, for 26,269,527 gas: the code-deposit cost alone |
| 131,073 B runtime | fails |
| 262,144 B initcode | accepted |
| 262,145 B initcode | rejected: "max initcode size exceeded" |
| Transaction gas limit 30,000,000 | accepted |
| Transaction gas limit 30,000,001, with a 200M block limit | rejected by the per-transaction cap |

A real verifier's code is nonzero and travels in the initcode, so its deployment also pays calldata for it. Measured with random nonzero code, copied out by a 14-byte prologue:

| Runtime size | Deployment gas | Left under the 30M cap |
|---|---:|---:|
| 96 KiB | 21,303,778 | 8.70M |
| 112 KiB | 24,845,538 | 5.15M |
| 120 KiB | 26,616,418 | 3.38M |
| 124 KiB | 27,501,858 | 2.50M |
| 128 KiB | 28,387,274 | 1.61M |

Each KiB of code costs about 221k gas to deploy: 200 per byte of code deposit plus 16 per byte of calldata. A 128 KiB verifier deploys as long as its constructor needs less than 1.6M gas; one that stores constants or takes large arguments should stay a few KiB smaller.

## What this means for a verifier on Monad

1. **Size a proof by bytes first.**
   - A transaction pays `max(21,000 + 16·nonzero + 4·zero + execution, 21,000 + 40·nonzero + 10·zero)`.
   - For a 100 KB proof of mostly nonzero bytes, the floor is 4.12M and the first ~2.46M of execution is hidden under it.
   - The Quantum Pools budget of 8.85M then leaves about 7.2M for execution at 100 KB, and about 7.8M at 60 KB.
   - Trading bytes for computation pays until execution passes 24 gas per byte. Unpacking compact encodings is free below that point.
   - Zero bytes cost a quarter as much, but packing 31-bit field elements tightly still beats padding them into 32-byte words.
2. **Precompute instead of computing.**
   - With memory at half a gas per word, a verifier can stage Merkle multiproofs, `eq` tables or twiddle factors in megabytes of memory.
   - With 128 KB of code, it can embed constants and read them with `CODECOPY` at 3 gas per word.
   - Verifiers tuned for Ethereum, such as `sol-whir-p3`, minimise memory and code size. Both constraints are much weaker here and should be re-tuned.
3. **Make gas independent of the proof.**
   - Monad charges the limit, so any data-dependent work makes every user overpay: variable multiproof deduplication, rejection-sampling loops, early exits.
   - Fixed-cost loops cost the same on average and let wallets submit the exact estimate.
4. **Keep the whole verifier in one contract.** Up to 128 KiB fits in one deployment transaction (28.4M gas, with 1.6M left for the constructor). Each additional contract touched costs 10,100 gas cold, and a `DELEGATECALL` split buys nothing here.
5. **Prefer the `KECCAK256` opcode for the transcript and commitments.**
   - A 64-byte Keccak costs 42 gas.
   - SHA-256 through its precompile costs 84 + 128 call overhead.
   - blake2f costs double.
   - A 4-ary Keccak node (128 B, one permutation) costs 54 gas, against 84 for the two binary nodes it replaces.
6. **Native prime-field arithmetic is the cheapest arithmetic the EVM has.** `MULMOD` is 8 gas for any modulus up to 2^256. Experiment 02 measures what small-field extensions cost by comparison.
7. **Elliptic curves cost more here.** A four-pairing Groth16 check is 905k gas in pairings alone, five times Ethereum. That is one more reason to keep curve-based wrappers out of the proof path.
8. **The hard ceiling is 30M gas per transaction, calldata floor included.** Monad has not adopted EIP-7976's 64-gas floor (MIP-15). If it ever did, a 100 KB proof would pay 6.5M at the floor, which argues for smaller proofs when costs are otherwise equal.

## Not measured

- Execution in the real Monad client. These are anvil figures, cross-checked against client source rather than run on a Monad node or testnet.
- The KZG point-evaluation precompile, priced at 4× in the source.
- Parallel-execution and reserve-balance effects, which do not change gas.
- How storage-page warming interacts across transactions in a block.

## Reproduce

```bash
./run.sh
```
