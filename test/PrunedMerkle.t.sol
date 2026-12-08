// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PrunedMerkle} from "../src/crypto/PrunedMerkle.sol";
import {PrunedMerkleRef} from "./reference/PrunedMerkleRef.sol";

contract MerkleHarness {
    function verifyNew(
        uint256[] calldata indices,
        bytes32[] calldata leaves,
        bytes32 root,
        uint256 depth,
        bytes calldata sibs,
        uint256 numSiblings
    ) external pure {
        uint256 off;
        assembly ("memory-safe") {
            off := sibs.offset
        }
        PrunedMerkle.verify(indices, leaves, root, depth, off, numSiblings);
    }

    function verifyFrontierDirect(
        uint256[] calldata indices,
        bytes32[] calldata leaves,
        bytes32 root,
        uint256 depth,
        bytes calldata sibs,
        uint256 numSiblings
    ) external pure {
        uint256 n = indices.length;
        uint256 frontier;
        uint256 off;
        assembly ("memory-safe") {
            frontier := mload(0x40)
            mstore(0x40, add(frontier, shl(6, add(n, 1))))
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let e := add(frontier, shl(6, i))
                mstore(e, calldataload(add(indices.offset, shl(5, i))))
                mstore(add(e, 0x20), calldataload(add(leaves.offset, shl(5, i))))
            }
            off := sibs.offset
        }
        PrunedMerkle.verifyFrontier(frontier, n, root, depth, off, numSiblings);
    }

    function verifyRef(
        uint256[] calldata indices,
        bytes32[] calldata leaves,
        bytes32 root,
        uint256 depth,
        bytes calldata sibs,
        uint256 numSiblings
    ) external pure {
        uint256 off;
        assembly ("memory-safe") {
            off := sibs.offset
        }
        PrunedMerkleRef.verify(indices, leaves, root, depth, off, numSiblings);
    }
}

/// @title PrunedMerkleTest
/// @notice Differential fuzz test of the in-place frontier walk against the pre-optimization walk on
///         random trees and query sets (with duplicates), honest pruned proofs and their mutations.
contract PrunedMerkleTest is Test {
    MerkleHarness private h;

    function setUp() public {
        h = new MerkleHarness();
    }

    struct Case {
        uint256 depth;
        bytes32[][] levels;
        uint256[] indices;
        bytes32[] leaves;
        bytes sibs;
    }

    function _build(uint256 seed, uint256 depth, uint256 q) private pure returns (Case memory c) {
        c.depth = depth;
        c.levels = new bytes32[][](depth + 1);
        uint256 n = 1 << depth;
        c.levels[0] = new bytes32[](n);
        for (uint256 i = 0; i < n; ++i) {
            c.levels[0][i] = keccak256(abi.encode(seed, "leaf", i));
        }
        for (uint256 l = 1; l <= depth; ++l) {
            uint256 m = n >> l;
            c.levels[l] = new bytes32[](m);
            for (uint256 i = 0; i < m; ++i) {
                c.levels[l][i] = keccak256(abi.encodePacked(c.levels[l - 1][2 * i], c.levels[l - 1][2 * i + 1]));
            }
        }
        c.indices = new uint256[](q);
        c.leaves = new bytes32[](q);
        for (uint256 i = 0; i < q; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, "q", i)));
            // Bias towards neighbours and duplicates of earlier queries.
            uint256 idx = (i > 0 && r % 4 == 0) ? (c.indices[r % i] ^ ((r >> 8) & 1)) : (r >> 16) % n;
            c.indices[i] = idx;
            c.leaves[i] = c.levels[0][idx];
        }
        c.sibs = _siblings(c);
    }

    /// @dev Pruned siblings in the order the walk consumes them (level by level, ascending index).
    function _siblings(Case memory c) private pure returns (bytes memory out) {
        uint256 q = c.indices.length;
        uint256[] memory f = new uint256[](q);
        uint256 m = 0;
        // sorted unique indices
        for (uint256 i = 0; i < q; ++i) {
            uint256 v = c.indices[i];
            uint256 pos = 0;
            while (pos < m && f[pos] < v) ++pos;
            if (pos < m && f[pos] == v) continue;
            for (uint256 k = m; k > pos; --k) {
                f[k] = f[k - 1];
            }
            f[pos] = v;
            ++m;
        }
        for (uint256 l = 0; l < c.depth; ++l) {
            uint256 w = 0;
            for (uint256 r = 0; r < m;) {
                uint256 idx = f[r];
                if (idx % 2 == 0 && r + 1 < m && f[r + 1] == idx + 1) {
                    r += 2;
                } else {
                    out = bytes.concat(out, c.levels[l][idx ^ 1]);
                    r += 1;
                }
                f[w++] = idx >> 1;
            }
            m = w;
        }
    }

    function _agree(Case memory c, bytes32 root, uint256 depth, bytes memory sibs, uint256 nSibs)
        private
        view
        returns (bool ok)
    {
        (bool okNew,) = address(h)
            .staticcall(abi.encodeCall(MerkleHarness.verifyNew, (c.indices, c.leaves, root, depth, sibs, nSibs)));
        (bool okRef,) = address(h)
            .staticcall(abi.encodeCall(MerkleHarness.verifyRef, (c.indices, c.leaves, root, depth, sibs, nSibs)));
        assertEq(okNew, okRef, "walks disagree");
        return okNew;
    }

    function testFuzz_HonestAndMutatedProofsAgree(uint256 seed, uint256 depth, uint256 q, uint256 pick) public view {
        depth = bound(depth, 1, 7);
        q = bound(q, 1, 24);
        Case memory c = _build(seed, depth, q);
        bytes32 root = c.levels[depth][0];
        uint256 nSibs = c.sibs.length / 32;

        assertTrue(_agree(c, root, depth, c.sibs, nSibs), "honest proof rejected");
        assertFalse(_agree(c, bytes32(uint256(root) ^ 1), depth, c.sibs, nSibs));
        assertFalse(_agree(c, root, depth + 1, c.sibs, nSibs));
        assertFalse(_agree(c, root, depth, bytes.concat(c.sibs, bytes32(0)), nSibs + 1));
        if (nSibs > 0) {
            bytes memory bad = bytes.concat(c.sibs);
            uint256 at = pick % bad.length;
            bad[at] = bytes1(uint8(bad[at]) ^ uint8(1 << (pick % 8)));
            assertFalse(_agree(c, root, depth, bad, nSibs));
            assertFalse(_agree(c, root, depth, c.sibs, nSibs - 1));
        }
        // Wrong leaf digest at one query (if that index is opened only there, the root changes).
        bytes32 saved = c.leaves[pick % q];
        c.leaves[pick % q] = bytes32(uint256(saved) ^ 1);
        assertFalse(_agree(c, root, depth, c.sibs, nSibs), "wrong leaf accepted");
        c.leaves[pick % q] = saved;
        // Out-of-range index.
        uint256 savedIdx = c.indices[pick % q];
        c.indices[pick % q] = savedIdx + (uint256(1) << depth);
        assertFalse(_agree(c, root, depth, c.sibs, nSibs), "out-of-range index accepted");
    }

    /// @notice Direct tests for `verifyFrontier` edge cases (`n == 0`, unsorted indices, `depth == 0`,
    ///         index `>= 2^224`, sentinel `type(uint256).max - 1`, and `numSiblings` shift overflow).
    function test_VerifyFrontier_EdgeCases() public {
        bytes32 leaf = keccak256("leaf0");

        // 1. Empty frontier (`n == 0`) reverts with InvalidMerkleProof().
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyFrontierDirect(new uint256[](0), new bytes32[](0), leaf, 0, hex"", 0);

        // 2. Honest treeDepth == 0: single leaf and consistent duplicate leaf both accept.
        uint256[] memory idx1 = new uint256[](1);
        bytes32[] memory lh1 = new bytes32[](1);
        idx1[0] = 0;
        lh1[0] = leaf;
        h.verifyFrontierDirect(idx1, lh1, leaf, 0, hex"", 0);
        h.verifyNew(idx1, lh1, leaf, 0, hex"", 0);

        uint256[] memory idx2 = new uint256[](2);
        bytes32[] memory lh2 = new bytes32[](2);
        idx2[0] = 0;
        idx2[1] = 0;
        lh2[0] = leaf;
        lh2[1] = leaf;
        h.verifyFrontierDirect(idx2, lh2, leaf, 0, hex"", 0);

        // Inconsistent duplicate at depth 0 reverts.
        lh2[1] = bytes32(uint256(leaf) ^ 1);
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyFrontierDirect(idx2, lh2, leaf, 0, hex"", 0);

        // Non-zero index at depth 0 reverts.
        idx1[0] = 1;
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyFrontierDirect(idx1, lh1, leaf, 0, hex"", 0);

        // 3. Unsorted indices revert in verifyFrontier.
        idx2[0] = 1;
        idx2[1] = 0;
        lh2[0] = leaf;
        lh2[1] = leaf;
        bytes32 root1 = keccak256(abi.encodePacked(leaf, leaf));
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyFrontierDirect(idx2, lh2, root1, 1, hex"", 0);

        // 4. Index >= 2^224 must revert in both verify (no shl(32) truncation) and verifyFrontier.
        idx1[0] = uint256(1) << 224;
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyNew(idx1, lh1, leaf, 0, hex"", 0);
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyFrontierDirect(idx1, lh1, leaf, 0, hex"", 0);

        // 5. Sentinel collision index `type(uint256).max - 1` (`not(1)`) must revert in verifyFrontier.
        idx1[0] = type(uint256).max - 1;
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyFrontierDirect(idx1, lh1, root1, 1, hex"", 0);

        // 6. Overflowing `numSiblings` (`1 << 251`) must revert instead of wrapping `sibEnd`.
        idx1[0] = 0;
        vm.expectRevert(PrunedMerkle.InvalidMerkleProof.selector);
        h.verifyFrontierDirect(idx1, lh1, leaf, 0, hex"", uint256(1) << 251);
    }

    /// @notice Arbitrary (mostly invalid) inputs: both walks must make the same decision.
    function testFuzz_ArbitraryInputsAgree(uint256 seed, uint256 depth, uint256 q, bytes memory sibs, uint256 nSibs)
        public
        view
    {
        depth = bound(depth, 0, 6);
        q = bound(q, 0, 8);
        nSibs = bound(nSibs, 0, sibs.length / 32 + 2);
        Case memory c;
        c.depth = depth;
        c.indices = new uint256[](q);
        c.leaves = new bytes32[](q);
        for (uint256 i = 0; i < q; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            c.indices[i] = r % ((uint256(1) << depth) + 2);
            c.leaves[i] = bytes32(r >> 128);
        }
        _agree(c, bytes32(seed), depth, sibs, nSibs);
    }
}
