# Workload `keccak-xN`

N Keccak-f[1600] permutations chained along a private 4-ary Merkle path, for N = 16, 20 and 64.

This is the hashing core of `qp-withdraw-v0`: one membership path in a 4-ary Keccak-256 tree, where every node is one permutation (four 32-byte children are 128 bytes, which fits Keccak-256's 136-byte rate with padding). N = 16 is the path alone, N = 20 is about a whole withdrawal, and N = 64 stands in for larger statements such as today's binary tree with two paths (~68 permutations).

## Statement

**Public.** N (it fixes the circuit) and the root `R`, a 256-bit Keccak-256 digest, given as four 64-bit lanes.

**Private.** Everything else:

- the N input states `S_1 … S_N`, each 25 lanes of 64 bits,
- the child position `p_i ∈ {0, 1, 2, 3}` of each node `i = 2 … N`,
- the sibling lanes (12 per node) and the leaf block (16 lanes for node 1).

**Relation.** The prover knows private values such that, for every `i = 1 … N`:

1. **Permutation.** `O_i = Keccak-f[1600](S_i)`, all 24 rounds, including ι.
2. **Padding and capacity.** `S_i` is the single padded block of a 128-byte message under Keccak-256 (the original Keccak padding byte `0x01`, as Ethereum's `KECCAK256` uses):
   - lanes 0–15 are the message (free, private),
   - lane 16 is `0x8000000000000001` (byte 128 is `0x01`, byte 135 is `0x80`, little-endian),
   - lanes 17–24 (the capacity) are 0.
3. **Digest.** `d_i` = lanes 0–3 of `O_i`. This is exactly `keccak256(message_i)`: the digest is the first 32 bytes of the state, little-endian lane by lane.
4. **Chaining (private wiring).** For `i ≥ 2`, lanes `4·p_i … 4·p_i + 3` of `S_i` equal `d_{i−1}`. `p_i` is private, so the verifier does not learn the path, and the circuit must constrain the selection, not hard-wire it. The other 12 message lanes of `S_i` are free (the siblings).
5. **Root.** `d_N = R`.

Lanes use Keccak's convention: lane `x + 5·y` holds `A[x, y]`, and byte `j` of the message is bits `8(j mod 8) … 8(j mod 8) + 7` of lane `⌊j/8⌋`.

## What a compliant implementation constrains

| | Constraint | Typical cost |
|---|---|---|
| C1 | N full permutations | dominates |
| C2 | Padding and capacity constants on every input | 9 lanes per permutation, linear |
| C3 | One-hot (or 2-bit) position selector per node, booleanity and sum | ~4–6 constraints per node |
| C4 | `selector_p · (S_i[4p + j] − d_{i−1}[j]) = 0` for p = 0…3, j = 0…3 | 16 lanes per node, degree 2 |
| C5 | Last digest equals the public root | 4 lanes, boundary |
| ZK | Nothing but `R` and N is revealed | hiding commitments and masked messages |

Each experiment reports which of C1–C5 and ZK an approach enforces. An approach that proves only C1 (N independent permutations) is reported as **permutations only**. Its wiring cost is then estimated, not measured, and the estimate is labelled.

## Reference witness

`experiments/04-keccak-circuit/common/keccak-xn` generates the witness deterministically from `(N, seed)`: a SplitMix64 stream fills the leaf block, the siblings and the positions in a fixed order. Every prover uses it, so all approaches prove the same statement. Its test checks the root against an independent Keccak-256 of each node's 128-byte message.

## Measures

For each approach and N, as [metrics.md](../docs/metrics.md) defines them:

- constraints, or columns and rows,
- **committed field elements**, with the field: this is the witness size that sets experiment 03's WHIR domain,
- prover time and peak RAM, native and WASM (`wasm-node`, and `wasm-chromium` where it runs), with witness generation included,
- proof size,
- whether the proof is zero-knowledge,
- the commitment scheme and its soundness regime, flagging any default that relies on a conjecture.
