// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LibSort} from "solady/utils/LibSort.sol";

/// @title PrunedMerkle
/// @notice Binary Merkle multiproof verifier matching Plonky3's `PrunedMerklePaths` frontier walk
///         with native EVM `KECCAK256` node compression (`cap_height = 0`), for Keccak-256 digests
///         or Keccak-256 truncated to their first `digestBytes` bytes.
/// @dev Uses Solady's audited `LibSort.insertionSort` to sort queried indices and deduplicates
///      shared parents bottom-up in flat linear memory, rejecting inconsistent duplicate openings,
///      wrong roots, and unconsumed/excess sibling digests.
library PrunedMerkle {
    error InvalidMerkleProof();

    /// @notice Verifies `leafHashes` at `indices` against binary Merkle `root` of depth `treeDepth`.
    /// @param indices Query leaf indices in `[0, 1 << treeDepth)` (arbitrary order, may contain duplicates).
    /// @param leafHashes Pre-hashed leaf digests (`keccak256(row || salt)`, truncated to `digestBytes`
    ///        and left-aligned) aligned 1:1 with `indices`.
    /// @param root Expected Merkle root, left-aligned with zero padding.
    /// @param treeDepth Height of the binary tree (`log2(numLeaves)`).
    /// @param sibCdOff Byte offset in `calldata` where the pruned sibling digests start.
    /// @param numSiblings Declared number of `digestBytes`-byte sibling digests at `sibCdOff`.
    /// @param digestBytes Digest length in bytes (at most 32): a node is the first `digestBytes`
    ///        bytes of `keccak256(left || right)` over the two `digestBytes`-byte children.
    function verify(
        uint256[] memory indices,
        bytes32[] memory leafHashes,
        bytes32 root,
        uint256 treeDepth,
        uint256 sibCdOff,
        uint256 numSiblings,
        uint256 digestBytes
    ) internal pure {
        uint256 q = indices.length;
        if (q == 0 || q != leafHashes.length) revert InvalidMerkleProof();

        // Pack `(index << 32) | querySlot` and sort ascending with Solady's audited insertionSort.
        uint256[] memory keys = new uint256[](q);
        assembly ("memory-safe") {
            let kPtr := add(keys, 32)
            let iPtr := add(indices, 32)
            for { let i := 0 } lt(i, q) { i := add(i, 1) } {
                mstore(add(kPtr, shl(5, i)), or(shl(32, mload(add(iPtr, shl(5, i)))), i))
            }
        }
        LibSort.insertionSort(keys);

        // Deduplicate sorted frontier and run the bottom-up frontier walk in flat linear memory.
        // Exact mirror of `p3-merkle-tree/src/pruning.rs::walk_frontier`.
        uint256 sibEnd = sibCdOff + numSiblings * digestBytes;
        assembly ("memory-safe") {
            let d := digestBytes
            let mask := not(sub(shl(shl(3, sub(32, d)), 1), 1))
            // Allocate two contiguous `q`-word scratch arrays (`fIdx`, `fHash`) from free memory.
            let fIdx := mload(0x40)
            let fHash := add(fIdx, shl(5, q))
            mstore(0x40, add(fHash, shl(5, q)))

            let kPtr := add(keys, 32)
            let lhPtr := add(leafHashes, 32)
            let len := 0

            for { let i := 0 } lt(i, q) { i := add(i, 1) } {
                let k := mload(add(kPtr, shl(5, i)))
                let idx := shr(32, k)
                let h := mload(add(lhPtr, shl(5, and(k, 0xffffffff))))
                switch and(gt(len, 0), eq(mload(add(fIdx, shl(5, sub(len, 1)))), idx))
                case 1 {
                    if iszero(eq(mload(add(fHash, shl(5, sub(len, 1)))), h)) {
                        mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()
                        revert(0x1c, 0x04)
                    }
                }
                default {
                    mstore(add(fIdx, shl(5, len)), idx)
                    mstore(add(fHash, shl(5, len)), h)
                    len := add(len, 1)
                }
            }

            let sibPtr := sibCdOff
            for { let level := 0 } lt(level, treeDepth) { level := add(level, 1) } {
                let nextLen := 0
                for { let i := 0 } lt(i, len) {} {
                    let idx := mload(add(fIdx, shl(5, i)))
                    let h := mload(add(fHash, shl(5, i)))
                    switch and(idx, 1)
                    case 0 {
                        mstore(0x00, h)
                        let nextI := add(i, 1)
                        switch and(lt(nextI, len), eq(mload(add(fIdx, shl(5, nextI))), add(idx, 1)))
                        case 1 {
                            mstore(d, mload(add(fHash, shl(5, nextI))))
                            i := add(i, 2)
                        }
                        default {
                            if iszero(lt(sibPtr, sibEnd)) {
                                mstore(0x00, 0xb05e92fa)
                                revert(0x1c, 0x04)
                            }
                            mstore(d, and(calldataload(sibPtr), mask))
                            sibPtr := add(sibPtr, d)
                            i := nextI
                        }
                    }
                    default {
                        if iszero(lt(sibPtr, sibEnd)) {
                            mstore(0x00, 0xb05e92fa)
                            revert(0x1c, 0x04)
                        }
                        mstore(0x00, and(calldataload(sibPtr), mask))
                        mstore(d, h)
                        sibPtr := add(sibPtr, d)
                        i := add(i, 1)
                    }
                    mstore(add(fIdx, shl(5, nextLen)), shr(1, idx))
                    mstore(add(fHash, shl(5, nextLen)), and(keccak256(0x00, shl(1, d)), mask))
                    nextLen := add(nextLen, 1)
                }
                len := nextLen
            }

            if iszero(and(and(eq(len, 1), iszero(mload(fIdx))), and(eq(mload(fHash), root), eq(sibPtr, sibEnd)))) {
                mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()
                revert(0x1c, 0x04)
            }
        }
    }
}
