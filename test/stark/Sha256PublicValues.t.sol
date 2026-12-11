// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5} from "../../src/fields/KoalaBear5.sol";
import {Sha256BlocksStarkVerifier} from "./generated/Sha256BlocksStarkVerifier.sol";

contract Sha256BlocksHarness is Sha256BlocksStarkVerifier {
    function evalConstraints(uint256[] memory pv) external pure returns (EF5) {
        ConstraintInputs memory io;
        io.publicValues = pv;
        return _evalConstraints(io);
    }
}

/// @notice The SHA-256 chip pins the digest's final words only modulo 2^32, so the generated verifier must reject
///         public limbs >= 2^16 (`prover/src/sha256/blocks_air.rs`, `air_admits_a_non_canonical_digest_limb`).
contract Sha256PublicValuesTest is Test {
    uint256 internal constant P = 0x7f000001;
    /// @dev `PublicValueOutOfRange()`.
    bytes4 internal constant OUT_OF_RANGE = 0xb709ef09;

    Sha256BlocksHarness internal h;

    function setUp() public {
        h = new Sha256BlocksHarness();
    }

    /// @dev SHA-256("abc") as 16-bit limbs, high limb of each word first.
    function _abc() internal pure returns (uint256[] memory pv) {
        uint32[8] memory d =
            [0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad];
        pv = new uint256[](16);
        for (uint256 k = 0; k < 8; ++k) {
            pv[2 * k] = d[k] >> 16;
            pv[2 * k + 1] = d[k] & 0xffff;
        }
    }

    function _assertOutOfRange(uint256[] memory pv) internal {
        vm.expectRevert(OUT_OF_RANGE);
        h.evalConstraints(pv);
    }

    /// @dev The AIR accepts H0 = (47737, 2130646720), i.e. (hi + 1, lo - 2^16 mod P).
    function test_RejectsTheNonCanonicalAbcDigest() public {
        uint256[] memory pv = _abc();
        pv[0] = 47737;
        pv[1] = 2130646720;
        // Read as small signed integers the limbs still encode the word: hi' * 2^16 + (lo' - P).
        assertEq((pv[0] << 16) - (P - pv[1]), 0xba7816bf);
        _assertOutOfRange(pv);
    }

    function testFuzz_RejectsAnyLimbAtLeast2To16(uint256 i, uint256 v) public {
        uint256[] memory pv = _abc();
        pv[bound(i, 0, 15)] = bound(v, 1 << 16, P - 1);
        _assertOutOfRange(pv);
    }

    /// @dev Canonical limbs pass the check (the harness's empty openings fail later, for other reasons).
    function testFuzz_CanonicalLimbsPassTheCheck(uint256 i, uint256 v) public view {
        uint256[] memory pv = _abc();
        pv[bound(i, 0, 15)] = bound(v, 0, (1 << 16) - 1);
        try h.evalConstraints(pv) {}
        catch (bytes memory err) {
            assertTrue(err.length < 4 || bytes4(err) != OUT_OF_RANGE);
        }
    }
}
