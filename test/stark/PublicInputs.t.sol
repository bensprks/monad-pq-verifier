// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PublicInputs} from "../../src/stark/PublicInputs.sol";

contract PublicInputsTest is Test {
    uint256 private constant P = 0x7f000001;

    function writeDigestExt(bytes32 digest) external pure returns (uint32[] memory inputs) {
        inputs = new uint32[](9);
        PublicInputs.writeDigest(inputs, 1, digest);
    }

    function writeLimbsExt(uint256 value, uint256 limbBits, uint256 numLimbs)
        external
        pure
        returns (uint32[] memory inputs)
    {
        inputs = new uint32[](numLimbs + 1);
        PublicInputs.writeLimbs(inputs, 1, value, limbBits, numLimbs);
    }

    function testFuzz_DigestLanesRoundTrip(uint32[8] memory lanes) public view {
        uint256 word;
        for (uint256 i = 0; i < 8; ++i) {
            lanes[i] = uint32(bound(lanes[i], 0, P - 1));
            word = (word << 32) | lanes[i];
        }
        uint32[] memory inputs = this.writeDigestExt(bytes32(word));
        assertEq(inputs[0], 0);
        for (uint256 i = 0; i < 8; ++i) {
            assertEq(inputs[1 + i], lanes[i]);
        }
    }

    function testFuzz_DigestRejectsAnyNonCanonicalLane(uint256 word, uint8 lane, uint32 excess) public {
        lane = uint8(bound(lane, 0, 7));
        uint256 value = bound(excess, P, type(uint32).max);
        uint256 shift = 224 - 32 * uint256(lane);
        word = (word & ~(uint256(type(uint32).max) << shift)) | (value << shift);
        vm.expectRevert(PublicInputs.NonCanonicalDigest.selector);
        this.writeDigestExt(bytes32(word));
    }

    function testFuzz_LimbsRecompose(uint256 value, uint8 limbBits, uint8 numLimbs) public view {
        limbBits = uint8(bound(limbBits, 1, 30));
        numLimbs = uint8(bound(numLimbs, 1, 255 / uint256(limbBits)));
        uint256 width = uint256(limbBits) * numLimbs;
        value = width >= 256 ? value : value & ((1 << width) - 1);
        uint32[] memory inputs = this.writeLimbsExt(value, limbBits, numLimbs);
        uint256 recomposed;
        for (uint256 i = numLimbs; i > 0; --i) {
            assertLt(inputs[i], 1 << limbBits);
            assertLt(inputs[i], P);
            recomposed = (recomposed << limbBits) | inputs[i];
        }
        assertEq(recomposed, value);
    }

    function test_LimbsRejectOutOfRange() public {
        vm.expectRevert(PublicInputs.ValueOutOfRange.selector);
        this.writeLimbsExt(1 << 60, 30, 2);
        vm.expectRevert(PublicInputs.ValueOutOfRange.selector);
        this.writeLimbsExt(1, 31, 1);
        vm.expectRevert(PublicInputs.ValueOutOfRange.selector);
        this.writeLimbsExt(1, 0, 1);
        vm.expectRevert(PublicInputs.ValueOutOfRange.selector);
        this.writeLimbsExt(0, 16, 16);
        assertEq(this.writeLimbsExt((1 << 60) - 1, 30, 2)[2], (1 << 30) - 1);
    }

    function testFuzz_AddressLimbsRecompose(address account) public pure {
        uint32[6] memory limbs = PublicInputs.encodeAddress(account);
        uint256 recomposed;
        for (uint256 i = 6; i > 0; --i) {
            assertLt(limbs[i - 1], i == 6 ? 1 << 25 : 1 << 27);
            recomposed = (recomposed << 27) | limbs[i - 1];
        }
        assertEq(recomposed, uint256(uint160(account)));
    }
}
