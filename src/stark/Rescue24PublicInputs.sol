// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {KoalaBear5} from "../fields/KoalaBear5.sol";

/// @notice Encodes the public statement of the v0.1.0 Rescue-24 withdrawal profile.
library Rescue24PublicInputs {
    uint256 internal constant MAX_AMOUNT = (1 << 60) - 1;
    uint256 private constant AMOUNT_LIMB_MASK = (1 << 30) - 1;
    uint256 private constant RECIPIENT_LIMB_MASK = (1 << 27) - 1;

    error AmountOutOfRange();
    error NonCanonicalDigest();

    /// @dev Each digest is eight canonical big-endian uint32 values with lane 0 first.
    function encode(bytes32 root, bytes32 nullifier, bytes32 changeNote, uint256 amount, address recipient)
        internal
        pure
        returns (uint32[] memory inputs)
    {
        if (amount > MAX_AMOUNT) revert AmountOutOfRange();

        inputs = new uint32[](32);
        _writeDigest(inputs, 0, root);
        _writeDigest(inputs, 8, nullifier);
        _writeDigest(inputs, 16, changeNote);
        // The bound above limits both limbs to 30 bits.
        // forge-lint: disable-next-line(unsafe-typecast)
        inputs[24] = uint32(amount & AMOUNT_LIMB_MASK);
        // forge-lint: disable-next-line(unsafe-typecast)
        inputs[25] = uint32(amount >> 30);
        uint32[6] memory limbs = encodeRecipient(recipient);
        for (uint256 i = 0; i < 6; ++i) {
            inputs[26 + i] = limbs[i];
        }
    }

    /// @notice Splits a recipient into six least-significant-first limbs of 27 bits.
    function encodeRecipient(address recipient) internal pure returns (uint32[6] memory limbs) {
        uint256 value = uint256(uint160(recipient));
        for (uint256 i = 0; i < 6; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            limbs[i] = uint32(value & RECIPIENT_LIMB_MASK);
            value >>= 27;
        }
    }

    function _writeDigest(uint32[] memory inputs, uint256 offset, bytes32 digest) private pure {
        if (!KoalaBear5.isCanonicalWord(uint256(digest))) revert NonCanonicalDigest();
        uint256 word = uint256(digest);
        for (uint256 i = 0; i < 8; ++i) {
            // The shift discards all but the high 32-bit lane.
            // forge-lint: disable-next-line(unsafe-typecast)
            inputs[offset + i] = uint32(word >> 224);
            word <<= 32;
        }
    }
}
