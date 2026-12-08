// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(require-revert-in-loop)
// Bounded proof-verification loops intentionally revert on invalid proof data.
import {LibSort} from "solady/utils/LibSort.sol";

/// @title PrunedMerkle
/// @notice Binary Merkle multiproof verifier matching Plonky3's `PrunedMerklePaths` frontier walk
///         with native EVM `KECCAK256` node compression (`cap_height = 0`).
/// @dev Leaves are walked bottom-up in ascending index order in flat linear memory, deduplicating
///      shared nodes and rejecting inconsistent duplicate openings, wrong roots, and unconsumed or
///      excess sibling digests. `verify` sorts arbitrary query order with Solady's audited
///      `LibSort.insertionSort`; `verifyFrontier` takes leaves that are already sorted.
library PrunedMerkle {
    error InvalidMerkleProof();

    /// @notice Verifies `leafHashes` at `indices` against binary Merkle `root` of depth `treeDepth`.
    /// @param indices Query leaf indices in `[0, 1 << treeDepth)` (arbitrary order, may contain duplicates).
    /// @param leafHashes Pre-hashed leaf digests (`keccak256(row || salt)`) aligned 1:1 with `indices`.
    /// @param root Expected 32-byte Merkle root.
    /// @param treeDepth Height of the binary tree (`log2(numLeaves)`).
    /// @param sibCdOff Byte offset in `calldata` where the pruned sibling digests start.
    /// @param numSiblings Declared number of 32-byte sibling digests at `sibCdOff`.
    function verify(
        uint256[] memory indices,
        bytes32[] memory leafHashes,
        bytes32 root,
        uint256 treeDepth,
        uint256 sibCdOff,
        uint256 numSiblings
    ) internal pure {
        uint256 q = indices.length;
        if (q == 0 || q != leafHashes.length) revert InvalidMerkleProof();

        // Pack `(index << 32) | querySlot` and sort ascending with Solady's audited insertionSort.
        uint256[] memory keys = new uint256[](q);
        assembly ("memory-safe") {
            let kPtr := add(keys, 32)
            let iPtr := add(indices, 32)
            for { let i := 0 } lt(i, q) { i := add(i, 1) } {
                let idx := mload(add(iPtr, shl(5, i)))
                if shr(224, idx) {
                    mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()
                    revert(0x1c, 0x04)
                }
                mstore(add(kPtr, shl(5, i)), or(shl(32, idx), i))
            }
        }
        LibSort.insertionSort(keys);

        // Lay the sorted leaves out as the frontier `(index, digest)` pairs `verifyFrontier` expects.
        uint256 frontier;
        assembly ("memory-safe") {
            frontier := mload(0x40)
            mstore(0x40, add(frontier, shl(6, add(q, 1))))
            let kPtr := add(keys, 32)
            let lhPtr := add(leafHashes, 32)
            for { let i := 0 } lt(i, q) { i := add(i, 1) } {
                let k := mload(add(kPtr, shl(5, i)))
                let e := add(frontier, shl(6, i))
                mstore(e, shr(32, k))
                mstore(add(e, 0x20), mload(add(lhPtr, shl(5, and(k, 0xffffffff)))))
            }
        }
        verifyFrontier(frontier, q, root, treeDepth, sibCdOff, numSiblings);
    }

    /// @notice Verifies `n` leaves given as `(index, digest)` word pairs at `frontier`, sorted by index.
    /// @dev Exact mirror of `p3-merkle-tree/src/pruning.rs::walk_frontier`. The buffer must have room for
    ///      `n + 1` pairs (one sentinel) and is overwritten. Indices must be non-decreasing (else revert);
    ///      equal indices must carry equal digests (else revert) and are merged. Each level is rewritten in
    ///      place: a node is written at or before the position of the first child it consumes.
    /// @param frontier Memory pointer to `n` sorted `(index, digest)` pairs (64 bytes each) plus one free pair.
    /// @param n Number of leaves (`> 0`).
    /// @param root Expected 32-byte Merkle root.
    /// @param treeDepth Height of the binary tree (`log2(numLeaves)`); leaves outside `[0, 2^treeDepth)` are
    ///        rejected by the final root-index check. Indices must be `< 2^224`.
    /// @param sibCdOff Byte offset in `calldata` where the pruned sibling digests start.
    /// @param numSiblings Declared number of 32-byte sibling digests at `sibCdOff`.
    function verifyFrontier(
        uint256 frontier,
        uint256 n,
        bytes32 root,
        uint256 treeDepth,
        uint256 sibCdOff,
        uint256 numSiblings
    ) internal pure {
        if (n == 0 || numSiblings > (type(uint256).max - sibCdOff) >> 5) revert InvalidMerkleProof();
        uint256 sibEnd = sibCdOff + (numSiblings << 5);
        assembly ("memory-safe") {
            // Merge equal indices (rejecting mismatched digests or a decreasing index).
            let w := frontier
            let end := add(frontier, shl(6, n))
            for { let r := add(frontier, 0x40) } lt(r, end) { r := add(r, 0x40) } {
                let idx := mload(r)
                let last := mload(w)
                switch eq(idx, last)
                case 1 {
                    if iszero(eq(mload(add(r, 0x20)), mload(add(w, 0x20)))) {
                        mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()
                        revert(0x1c, 0x04)
                    }
                }
                default {
                    if lt(idx, last) {
                        mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()
                        revert(0x1c, 0x04)
                    }
                    w := add(w, 0x40)
                    mstore(w, idx)
                    mstore(add(w, 0x20), mload(add(r, 0x20)))
                }
            }
            // Indices are non-decreasing, so `mload(w)` is the maximum; guard `< 2^224` so no index
            // can ever collide with the `not(0)` sentinel (`idx + 1 == not(0)`).
            if shr(224, mload(w)) {
                mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()
                revert(0x1c, 0x04)
            }
            end := add(w, 0x40)

            // Bottom-up walk. A sentinel index (`2^256 - 1`) after the last pair ends every sibling search.
            // Sibling reads are not bounds-checked one by one: the final `sib == sibEnd` check rejects both
            // over- and under-consumption (reads past `sibEnd` stay inside calldata or return zeros).
            let sib := sibCdOff
            for { let level := 0 } lt(level, treeDepth) { level := add(level, 1) } {
                mstore(end, not(0))
                w := frontier
                for { let r := frontier } lt(r, end) {} {
                    let idx := mload(r)
                    switch and(idx, 1)
                    case 0 {
                        mstore(0x00, mload(add(r, 0x20)))
                        switch eq(mload(add(r, 0x40)), add(idx, 1))
                        case 1 {
                            mstore(0x20, mload(add(r, 0x60)))
                            r := add(r, 0x80)
                        }
                        default {
                            mstore(0x20, calldataload(sib))
                            sib := add(sib, 0x20)
                            r := add(r, 0x40)
                        }
                    }
                    default {
                        mstore(0x00, calldataload(sib))
                        mstore(0x20, mload(add(r, 0x20)))
                        sib := add(sib, 0x20)
                        r := add(r, 0x40)
                    }
                    mstore(w, shr(1, idx))
                    mstore(add(w, 0x20), keccak256(0x00, 0x40))
                    w := add(w, 0x40)
                }
                end := w
            }

            if iszero(
                and(
                    and(eq(end, add(frontier, 0x40)), iszero(mload(frontier))),
                    and(eq(mload(add(frontier, 0x20)), root), eq(sib, sibEnd))
                )
            ) {
                mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()
                revert(0x1c, 0x04)
            }
        }
    }
}
// forge-lint: disable-end(require-revert-in-loop)
