// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {KoalaBear5} from "../fields/KoalaBear5.sol";

/// @title PublicInputs
/// @notice Canonical encodings for the `uint32[]` public inputs of an `IStarkVerifier` statement.
/// @dev Every encoded value is a canonical KoalaBear element (`< P`). The generic verifier absorbs all
///      public inputs into the Fiat-Shamir transcript before sampling challenges, so a value is bound to
///      the proof even if no AIR constraint reads it. A field outside the public inputs is not bound.
library PublicInputs {
    /// @notice Number of 27-bit limbs in an encoded EVM address.
    uint256 internal constant ADDRESS_LIMBS = 6;
    uint256 private constant ADDRESS_LIMB_MASK = (1 << 27) - 1;

    error NonCanonicalDigest();
    error ValueOutOfRange();

    /// @notice Writes a digest as eight big-endian 32-bit lanes, lane 0 first (the most significant
    ///         lane of the `bytes32`). Reverts unless every lane is below the KoalaBear modulus.
    function writeDigest(uint32[] memory inputs, uint256 offset, bytes32 digest) internal pure {
        if (!KoalaBear5.isCanonicalWord(uint256(digest))) revert NonCanonicalDigest();
        uint256 word = uint256(digest);
        for (uint256 i = 0; i < 8; ++i) {
            // The shift discards all but the high 32-bit lane.
            // forge-lint: disable-next-line(unsafe-typecast)
            inputs[offset + i] = uint32(word >> 224);
            word <<= 32;
        }
    }

    /// @notice Reduces each big-endian 32-bit lane of `word` modulo `KoalaBear5.P`, returning a
    ///         canonical word accepted by `writeDigest`.
    function reduce(bytes32 word) internal pure returns (bytes32 out) {
        uint256 w = uint256(word);
        uint256 p = KoalaBear5.P;
        uint256 res;
        assembly ("memory-safe") {
            res := shl(224, mod(shr(224, w), p))
            res := or(res, shl(192, mod(and(shr(192, w), 0xffffffff), p)))
            res := or(res, shl(160, mod(and(shr(160, w), 0xffffffff), p)))
            res := or(res, shl(128, mod(and(shr(128, w), 0xffffffff), p)))
            res := or(res, shl(96, mod(and(shr(96, w), 0xffffffff), p)))
            res := or(res, shl(64, mod(and(shr(64, w), 0xffffffff), p)))
            res := or(res, shl(32, mod(and(shr(32, w), 0xffffffff), p)))
            res := or(res, mod(and(w, 0xffffffff), p))
        }
        out = bytes32(res);
    }

    /// @notice Writes `value` as `numLimbs` least-significant-first limbs of `limbBits <= 30` bits.
    ///         Reverts unless `numLimbs >= 1`, `limbBits * numLimbs <= 255`, and `value < 2^(limbBits * numLimbs)`.
    function writeLimbs(uint32[] memory inputs, uint256 offset, uint256 value, uint256 limbBits, uint256 numLimbs)
        internal
        pure
    {
        if (
            limbBits == 0 || limbBits > 30 || numLimbs == 0 || numLimbs > 255 / limbBits
                || value >> (limbBits * numLimbs) != 0
        ) {
            revert ValueOutOfRange();
        }
        uint256 mask = (1 << limbBits) - 1;
        for (uint256 i = 0; i < numLimbs; ++i) {
            // `mask` keeps at most 30 bits.
            // forge-lint: disable-next-line(unsafe-typecast)
            inputs[offset + i] = uint32(value & mask);
            value >>= limbBits;
        }
    }

    /// @notice Splits an address into six least-significant-first limbs of 27 bits.
    function encodeAddress(address account) internal pure returns (uint32[ADDRESS_LIMBS] memory limbs) {
        uint256 value = uint256(uint160(account));
        for (uint256 i = 0; i < ADDRESS_LIMBS; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            limbs[i] = uint32(value & ADDRESS_LIMB_MASK);
            value >>= 27;
        }
    }

    /// @notice Writes `encodeAddress(account)` at `offset`.
    function writeAddress(uint32[] memory inputs, uint256 offset, address account) internal pure {
        uint32[ADDRESS_LIMBS] memory limbs = encodeAddress(account);
        for (uint256 i = 0; i < ADDRESS_LIMBS; ++i) {
            inputs[offset + i] = limbs[i];
        }
    }
}
