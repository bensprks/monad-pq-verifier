// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {TargetSumXmss} from "../../src/sig/TargetSumXmss.sol";
import {TargetSumXmssRef as Ref} from "./TargetSumXmssRef.sol";

/// @dev External entry points so the checks pass `bytes calldata` signatures and observe the
///      memory words the Yul verifier borrows as scratch.
contract TargetSumXmssSymbolicHarness {
    function unpack(uint256 raw) external pure returns (uint256 b, uint256 v, uint256 t, uint256 h) {
        return TargetSumXmss.unpack(TargetSumXmss.Params.wrap(raw));
    }

    function params(uint256 b, uint256 v, uint256 t, uint256 h) external pure returns (uint256) {
        return TargetSumXmss.Params.unwrap(TargetSumXmss.params(b, v, t, h));
    }

    /// @notice `TargetSumXmss.verify`, plus the free memory pointer before and after the call and
    ///         the word at 0x60 (Solidity's zero slot) after it.
    function verify(uint256 p, bytes32 seed, bytes32 root, uint256 leafIndex, bytes32 message, bytes calldata signature)
        external
        pure
        returns (bool valid, uint256 fmpBefore, uint256 fmpAfter, uint256 zeroSlot)
    {
        assembly ("memory-safe") {
            fmpBefore := mload(0x40)
        }
        valid = TargetSumXmss.verify(TargetSumXmss.Params.wrap(p), seed, root, leafIndex, message, signature);
        assembly ("memory-safe") {
            fmpAfter := mload(0x40)
            zeroSlot := mload(0x60)
        }
    }
}

/// @title TargetSumXmssSymbolicTest
/// @notice Halmos checks (`check_*`) for `TargetSumXmss`: `params`/`unpack` validation over every
///         input, and the production Yul `verify` (the 1/2/4-grouped chain walk, the chunk
///         extraction, the Merkle walk) against the plain-loop reference `TargetSumXmssRef.verify`
///         for every chain step count 0 .. 15, with the free memory pointer restored and the zero
///         slot left zero. Keccak-256 is an uninterpreted function to Halmos, so equal results mean
///         both verifiers hash the same inputs in the same order.
/// @dev Run with `halmos --contract TargetSumXmssSymbolicTest`.
contract TargetSumXmssSymbolicTest is Test {
    TargetSumXmssSymbolicHarness internal harness;

    function setUp() public {
        harness = new TargetSumXmssSymbolicHarness();
    }

    function _valid(uint256 b, uint256 v, uint256 t, uint256 h) private pure returns (bool) {
        return b >= 1 && b <= 8 && v >= 1 && v * b <= 256 && t <= v * ((1 << b) - 1) && h >= 1 && h <= 32;
    }

    /// @notice `unpack` returns the packed fields iff they form a valid set, and reverts
    ///         `InvalidParameters` otherwise, for every 256-bit word.
    function check_unpackValidation(uint256 raw) public view {
        uint256 b = raw & 0xff;
        uint256 v = (raw >> 8) & 0xffff;
        uint256 t = (raw >> 24) & 0xffff;
        uint256 h = raw >> 40;
        try harness.unpack(raw) returns (uint256 b2, uint256 v2, uint256 t2, uint256 h2) {
            assert(_valid(b, v, t, h));
            assert(b2 == b && v2 == v && t2 == t && h2 == h);
        } catch (bytes memory reason) {
            assert(!_valid(b, v, t, h));
            assert(bytes4(reason) == TargetSumXmss.InvalidParameters.selector && reason.length == 4);
        }
    }

    /// @notice `params(b, v, t, h)` packs without truncation: it succeeds iff the fields form a
    ///         valid set, and then `unpack` returns them unchanged.
    function check_paramsRoundTrip(uint256 b, uint256 v, uint256 t, uint256 h) public view {
        try harness.params(b, v, t, h) returns (uint256 raw) {
            assert(_valid(b, v, t, h));
            (uint256 b2, uint256 v2, uint256 t2, uint256 h2) = harness.unpack(raw);
            assert(b2 == b && v2 == v && t2 == t && h2 == h);
        } catch {
            assert(!_valid(b, v, t, h));
        }
    }

    /// @notice One 16-step chain (`b = 4`, `v = 1`, `h = 1`, every target 0 .. 15): Yul `verify`
    ///         equals the reference for every digest chunk, i.e. every chain step count 0 .. 15
    ///         through the 1/2/4 grouping, both leaves and arbitrary key, message and signature words.
    /// @custom:halmos --loop 17 --solver-timeout-branching 200
    function check_verifyMatchesReference_w16(
        uint8 target,
        bool rightLeaf,
        bytes32 seed,
        bytes32 root,
        bytes32 message,
        bytes32 rho,
        bytes32 y0,
        bytes32 sibling
    ) public view {
        vm.assume(target <= 15);
        // Branch rather than select, so each path has a concrete leaf index (Halmos needs concrete
        // memory offsets, and the Merkle step places the node by the index bit).
        uint256 leafIndex = 0;
        if (rightLeaf) leafIndex = 1;
        bytes memory sig = abi.encodePacked(rho, y0, sibling);
        _checkAgainstReference(Ref.Params(4, 1, target, 1), seed, root, leafIndex, message, sig);
    }

    /// @notice Two 4-step chains and a height-2 tree (`b = 2`, `v = 2`, `h = 2`, every target
    ///         0 .. 6, every leaf): covers the per-chain public-key layout, consecutive chains
    ///         sharing the scratch words, and both Merkle orientations at each level.
    /// @custom:halmos --loop 8 --solver-timeout-branching 200
    function check_verifyMatchesReference_twoChains(
        uint8 target,
        uint8 leaf,
        bytes32 seed,
        bytes32 root,
        bytes32 message,
        bytes32 rho,
        bytes32 y0,
        bytes32 y1,
        bytes32 s0,
        bytes32 s1
    ) public view {
        vm.assume(target <= 6 && leaf <= 3);
        bytes memory sig = abi.encodePacked(rho, y0, y1, s0, s1);
        uint256 leafIndex = 0;
        if (leaf == 1) leafIndex = 1;
        else if (leaf == 2) leafIndex = 2;
        else if (leaf == 3) leafIndex = 3;
        _checkAgainstReference(Ref.Params(2, 2, target, 2), seed, root, leafIndex, message, sig);
    }

    function _checkAgainstReference(
        Ref.Params memory p,
        bytes32 seed,
        bytes32 root,
        uint256 leafIndex,
        bytes32 message,
        bytes memory sig
    ) private view {
        uint256 packed = p.b | (p.v << 8) | (p.t << 24) | (p.h << 40);
        (bool valid, uint256 fmpBefore, uint256 fmpAfter, uint256 zeroSlot) =
            harness.verify(packed, seed, root, leafIndex, message, sig);
        assert(fmpAfter == fmpBefore);
        assert(zeroSlot == 0);
        assert(valid == Ref.verify(p, seed, root, leafIndex, message, sig));
        // Not vacuous: against the root the plain loops compute, Yul accepts exactly the
        // signatures whose digest meets the target.
        (bytes32 refRoot, bool ok) = Ref.computeRoot(p, seed, leafIndex, message, sig);
        (valid,,,) = harness.verify(packed, seed, refRoot, leafIndex, message, sig);
        assert(valid == ok);
    }
}
