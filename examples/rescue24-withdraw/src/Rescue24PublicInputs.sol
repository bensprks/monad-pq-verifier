// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PublicInputs} from "../../../src/stark/PublicInputs.sol";

/// @notice Encodes the public statement of the reference Rescue-24 withdrawal profile.
library Rescue24PublicInputs {
    uint256 internal constant MAX_AMOUNT = (1 << 60) - 1;

    error AmountOutOfRange();

    /// @dev Each digest is eight canonical big-endian uint32 values with lane 0 first.
    function encode(bytes32 root, bytes32 nullifier, bytes32 changeNote, uint256 amount, address recipient)
        internal
        pure
        returns (uint32[] memory inputs)
    {
        if (amount > MAX_AMOUNT) revert AmountOutOfRange();

        inputs = new uint32[](32);
        PublicInputs.writeDigest(inputs, 0, root);
        PublicInputs.writeDigest(inputs, 8, nullifier);
        PublicInputs.writeDigest(inputs, 16, changeNote);
        PublicInputs.writeLimbs(inputs, 24, amount, 30, 2);
        PublicInputs.writeAddress(inputs, 26, recipient);
    }

    /// @notice Splits a recipient into six least-significant-first limbs of 27 bits.
    function encodeRecipient(address recipient) internal pure returns (uint32[6] memory) {
        return PublicInputs.encodeAddress(recipient);
    }
}
