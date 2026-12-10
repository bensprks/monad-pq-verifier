// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {UniStarkVerifier} from "../../src/stark/UniStarkVerifier.sol";

/// @title Rsa2048ChallengeValues
/// @notice Challenge-value hook of the `rsa2048` test AIR (`prover/src/rsa2048/air.rs`):
///         `[N(gamma), EM(gamma)]` over 2^11-adic limbs, where the public inputs are the 187 modulus
///         limbs (least significant first) and the 16 big-endian 16-bit limbs of a SHA-256 digest,
///         and `EM = 00 01 FF.. 00 || DigestInfo(SHA-256) || digest` (PKCS#1 v1.5, 256 bytes). It
///         rejects public inputs outside their canonical encoding.
abstract contract Rsa2048ChallengeValues is UniStarkVerifier {
    using KoalaBear5 for EF5;

    uint256 internal constant LIMBS = 187;
    uint256 internal constant DIGEST_LIMBS = 16;
    uint256 internal constant NUM_PUBLIC = LIMBS + DIGEST_LIMBS;
    /// @dev 256-bit words 1..7 of `EM` (word 0 is the digest): the DigestInfo, its `00` separator and
    ///      the `FF` padding, then `00 01` on top.
    uint256 private constant EM_W1 = 0xffffffffffffffffffffffff003031300d060960864801650304020105000420;
    uint256 private constant EM_FF = type(uint256).max;
    uint256 private constant EM_W7 = (1 << 241) - 1;

    /// @dev 0x8b74c4f6
    error NonCanonicalPublicInput();

    constructor(StarkParams memory sp, FriParams memory fp) UniStarkVerifier(sp, fp) {}

    function _challengeValues(uint256[] memory pv, EF5[] memory challenges)
        internal
        pure
        virtual
        override
        returns (EF5[] memory values)
    {
        if (pv.length != NUM_PUBLIC) revert NonCanonicalPublicInput();
        EF5 gamma = challenges[0];
        // Limbs below 2^11 are what the chip's no-wraparound bound assumes; a 2048-bit modulus has a
        // top limb of 2 or 3, and an RSA modulus is odd.
        EF5 n = KoalaBear5.ZERO;
        for (uint256 j = LIMBS; j > 0; --j) {
            uint256 limb = pv[j - 1];
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (limb >= 1 << 11) revert NonCanonicalPublicInput();
            n = n.mul(gamma).add(EF5.wrap(limb));
        }
        if (pv[LIMBS - 1] < 2 || pv[LIMBS - 1] > 3 || pv[0] & 1 == 0) revert NonCanonicalPublicInput();
        uint256[8] memory w;
        for (uint256 i = 0; i < DIGEST_LIMBS; ++i) {
            uint256 limb = pv[LIMBS + i];
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (limb >= 1 << 16) revert NonCanonicalPublicInput();
            w[0] |= limb << (16 * (DIGEST_LIMBS - 1 - i));
        }
        w[1] = EM_W1;
        for (uint256 k = 2; k < 7; ++k) {
            w[k] = EM_FF;
        }
        w[7] = EM_W7;
        EF5 em = KoalaBear5.ZERO;
        for (uint256 k = LIMBS; k > 0; --k) {
            uint256 bit = 11 * (k - 1);
            (uint256 word, uint256 shift) = (bit >> 8, bit & 255);
            uint256 v = w[word] >> shift;
            if (shift > 245 && word < 7) v |= w[word + 1] << (256 - shift);
            em = em.mul(gamma).add(EF5.wrap(v & 0x7ff));
        }
        values = new EF5[](2);
        values[0] = n;
        values[1] = em;
    }
}
