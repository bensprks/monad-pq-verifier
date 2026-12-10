// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {TargetSumXmss} from "../../src/sig/TargetSumXmss.sol";

/// @notice Library-only benchmark target for `scripts/bench_sig.py`: reverts unless the signature verifies.
abstract contract TargetSumXmssBenchBase {
    error InvalidSignature();

    function params() internal view virtual returns (TargetSumXmss.Params);

    function verify(bytes32 publicSeed, bytes32 root, uint256 leafIndex, bytes32 message, bytes calldata signature)
        external
        view
    {
        if (!TargetSumXmss.verify(params(), publicSeed, root, leafIndex, message, signature)) {
            revert InvalidSignature();
        }
    }
}

/// @notice Parameters fixed at deployment (the `w` sweep); unpacked at run time.
contract TargetSumXmssBench is TargetSumXmssBenchBase {
    TargetSumXmss.Params internal immutable PARAMS;

    constructor(TargetSumXmss.Params p) {
        TargetSumXmss.unpack(p);
        PARAMS = p;
    }

    function params() internal view override returns (TargetSumXmss.Params) {
        return PARAMS;
    }
}

/// @notice The production sets as compile-time constants, as an account would use them.
contract TargetSumXmssW16H10Bench is TargetSumXmssBenchBase {
    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_H10;
    }
}

contract TargetSumXmssW16H14Bench is TargetSumXmssBenchBase {
    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_H14;
    }
}

/// @notice Minimal account-side one-time-leaf enforcement: the public key is immutable and one
///         storage slot holds `next unused leaf + 1`, initialised to 1 so every accepted signature
///         is a nonzero-to-nonzero `SSTORE`.
abstract contract TargetSumXmssAccountBase {
    error InvalidSignature();
    error LeafAlreadyUsed();

    bytes32 internal immutable SEED;
    bytes32 internal immutable ROOT;
    uint256 internal nextLeafPlusOne = 1;

    constructor(bytes32 publicSeed, bytes32 root) {
        SEED = publicSeed;
        ROOT = root;
    }

    function params() internal view virtual returns (TargetSumXmss.Params);

    function nextLeaf() external view returns (uint256) {
        return nextLeafPlusOne - 1;
    }

    /// @notice Accepts `message` signed under any leaf at or above the next unused one, then retires
    ///         every leaf up to and including `leafIndex`.
    function consume(uint256 leafIndex, bytes32 message, bytes calldata signature) external {
        if (leafIndex < nextLeafPlusOne - 1) revert LeafAlreadyUsed();
        if (!TargetSumXmss.verify(params(), SEED, ROOT, leafIndex, message, signature)) revert InvalidSignature();
        nextLeafPlusOne = leafIndex + 2;
    }
}

contract TargetSumXmssAccountBench is TargetSumXmssAccountBase {
    TargetSumXmss.Params internal immutable PARAMS;

    constructor(TargetSumXmss.Params p, bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {
        TargetSumXmss.unpack(p);
        PARAMS = p;
    }

    function params() internal view override returns (TargetSumXmss.Params) {
        return PARAMS;
    }
}

contract TargetSumXmssAccountW16H10Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_H10;
    }
}

contract TargetSumXmssAccountW16H14Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_H14;
    }
}
