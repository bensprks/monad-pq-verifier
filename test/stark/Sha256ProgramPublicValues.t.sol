// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5} from "../../src/fields/KoalaBear5.sol";
import {Sha256BlocksProgramStarkVerifier} from "./generated/Sha256BlocksProgramStarkVerifier.sol";

contract Sha256BlocksProgramHarness is Sha256BlocksProgramStarkVerifier {
    function evalConstraints(uint256[] memory pv) external pure returns (EF5) {
        ConstraintInputs memory io;
        io.publicValues = pv;
        return _evalConstraints(io);
    }
}

/// @notice The program-mode SHA-256 verifier applies the same public-limb range check as the straight-line one
///         (`Sha256PublicValues.t.sol`).
contract Sha256ProgramPublicValuesTest is Test {
    uint256 internal constant P = 0x7f000001;
    /// @dev `PublicValueOutOfRange()`.
    bytes4 internal constant OUT_OF_RANGE = 0xb709ef09;

    Sha256BlocksProgramHarness internal h;

    function setUp() public {
        h = new Sha256BlocksProgramHarness();
    }

    function _limbs(uint256 seed) internal pure returns (uint256[] memory pv) {
        pv = new uint256[](16);
        for (uint256 k = 0; k < 16; ++k) {
            pv[k] = uint256(keccak256(abi.encode(seed, k))) & 0xffff;
        }
    }

    function testFuzz_RejectsAnyLimbAtLeast2To16(uint256 seed, uint256 i, uint256 v) public {
        uint256[] memory pv = _limbs(seed);
        pv[bound(i, 0, 15)] = bound(v, 1 << 16, P - 1);
        vm.expectRevert(OUT_OF_RANGE);
        h.evalConstraints(pv);
    }

    /// @dev Canonical limbs pass the check (the harness's empty openings fail later, for other reasons).
    function testFuzz_CanonicalLimbsPassTheCheck(uint256 seed) public view {
        try h.evalConstraints(_limbs(seed)) {}
        catch (bytes memory err) {
            assertTrue(err.length < 4 || bytes4(err) != OUT_OF_RANGE);
        }
    }
}
