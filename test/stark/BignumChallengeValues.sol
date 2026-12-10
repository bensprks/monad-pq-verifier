// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {UniStarkVerifier} from "../../src/stark/UniStarkVerifier.sol";

/// @title BignumChallengeValues
/// @notice Challenge-value hook of the `bignum` test AIR: the modulus `N`, given as its 16 public
///         2^11-adic limbs, evaluated at the aux challenge `gamma` (`N(gamma) = sum_j n_j gamma^j`).
///         An application would read the limbs from its own registry instead of the public inputs.
abstract contract BignumChallengeValues is UniStarkVerifier {
    using KoalaBear5 for EF5;

    constructor(StarkParams memory sp, FriParams memory fp) UniStarkVerifier(sp, fp) {}

    function _challengeValues(uint256[] memory publicValues, EF5[] memory challenges)
        internal
        pure
        virtual
        override
        returns (EF5[] memory values)
    {
        EF5 gamma = challenges[0];
        EF5 acc = KoalaBear5.ZERO;
        for (uint256 j = publicValues.length; j > 0; --j) {
            acc = acc.mul(gamma).add(EF5.wrap(publicValues[j - 1])); // canonical `< P`: coefficient 0
        }
        values = new EF5[](1);
        values[0] = acc;
    }
}
