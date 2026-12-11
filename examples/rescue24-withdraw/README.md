# Reference example: Rescue-24 withdrawal

A privacy-pool withdrawal statement built only from the core primitives. It shows how an application defines a circuit, generates and pins its verifier, encodes public inputs, and proves in Rust. Applications such as Quantum Pools define their own statements. This one is a working reference and the benchmark for the whole stack.

| | |
|---|---|
| Statement | 36 Rescue-24 compressions: nullifier, change note, note opening and a depth-32 Merkle path, plus 60-bit value conservation |
| Circuit | `Rescue24WithdrawAir`, 73 columns × 512 rows (`prover/src/examples/rescue24_withdraw`) |
| 100-bit verifier | `Rescue24Withdraw100Verifier` ([profile](profile.json)), 85.4 KB runtime, 100.98-bit classical (~49.2b CMS19 QROM), 248-bit leaf salt, 48.8 KB proofs, **2.78M** charged gas (0.30% spread), 3.83 s browser (4t Chromium, 138 MiB) |
| **128-bit / ≥64b QROM verifier** | `Rescue24Withdraw128Verifier` ([profile-128](profile-128.json)), 85.4 KB runtime, **128-bit classical / 64.46-bit concrete CMS19 QROM** (`131.5` RBR), 248-bit leaf salt (`> 2^112` QROM HVZK salt floor), **59.5 KB** proofs, **3.32M** charged gas (0.50% spread), **3.57 s** browser (4t Chromium, 138 MiB; `b = 10` variant proves in **1.23 s / 75 MiB** at 61.5 KB) |

## Verify

Deploy `Rescue24Withdraw128Verifier` (for ≥128-bit classical / ≥64-bit QROM) or `Rescue24Withdraw100Verifier` and pin its address in the pool. The [profile-128](profile-128.json) and [profile](profile.json) files record each verifier's expected `configHash()`, AIR digest, proof parameters, and compiler settings. Use `Rescue24PublicInputs` from the pool to construct the verified statement from its own root and the amount and recipient it will pay:

```solidity
uint32[] memory inputs = Rescue24PublicInputs.encode(root, nullifier, changeNote, amount, recipient);
verifier.verify(inputs, proof);
```

| Public inputs | Encoding |
|---|---|
| `[0, 8)`, `[8, 16)`, `[16, 24)` | Merkle root, nullifier, change note. Each is an EVM `bytes32` with eight big-endian 32-bit lanes in order, lane 0 at the most significant end. Each lane is strictly below the KoalaBear modulus. |
| `[24, 26)` | Unsigned amount in the pool's accounting unit, low then high 30-bit limb. The bound is `2^60 - 1` units per note and withdrawal. |
| `[26, 32)` | Recipient address as six 27-bit limbs, least significant first. The top limb uses 25 bits. |

These encodings match Solidity's big-endian word convention for application digests and the existing Rescue-24 hash library. A digest encoded with lane 0 in the low word must be reordered at the boundary. The verifier ABI still takes `uint32[]` and raw proof bytes. Inside the packed proof, field elements use the existing little-endian Montgomery encoding.

Create a note with `precommitment = C(nullifierSecret, noteSecret, DOMAIN_PK)` and `leaf = C(precommitment, [valueLo, valueHi, label0, …, label5], DOMAIN_LEAF)`. The public nullifier is `C(nullifierSecret, [1, 0, …, 0], DOMAIN_NH)`. For each tree level, use `DOMAIN_NODE` and order the inputs according to the leaf index. The change note keeps the six label lanes.

## Prove

Build a `WithdrawalWitness` with the private note, change precommitment, leaf index, siblings from leaf to root, amount and recipient. Pass it to `prove_withdrawal` with an RNG seeded from fresh secret entropy. The result holds the canonical `public_inputs` and packed `proof` bytes; `root()`, `nullifier()` and `change_note()` return the digests in Solidity `bytes32` order.

```bash
cd prover
cargo run --locked --release --example rescue24_withdraw
```

## What a pool must still handle

The reference AIR binds one depth-32 state root, a nullifier, a change note, the amount, and the recipient. A pool must authenticate that root and enforce single-use nullifiers. Association membership, relayer terms, and any explicit pool or chain context need a statement that covers those fields. Supporting wider amounts also requires a new AIR and profile.

- **Unbound fields.** A relayer can change anything outside the public inputs. Under this statement, pay exactly the verified amount to the verified recipient, and do not take a fee from calldata. Do not share roots across deployments or chains. A statement that needs relayer fees, emitted ciphertexts or chain and pool context adds a public digest over them (see [Public inputs](../../docs/INTEGRATION.md#public-inputs)).
- **Amount unit.** A native MON pool using this profile can fix its accounting unit at **1 gwei (10⁹ wei)**. That supports up to **1,152,921,504.606846975 MON** per note. Check that the amount in wei is an exact multiple of 1 gwei before crediting a deposit, then check the 60-bit bound on the converted amount before committing the note. Use gwei throughout note values, change, and proof inputs. Compute the actual payout from the verified amount by multiplying by 1 gwei at the custody boundary. A pool that uses wei as its accounting unit has a limit of about 1.153 MON.
- **Note encryption.** If the pool posts note openings on chain, for example change notes for wallet recovery, encrypt them with a post-quantum KEM such as ML-KEM-768. ECDH ciphertexts can be stored now and decrypted by a future quantum computer.
