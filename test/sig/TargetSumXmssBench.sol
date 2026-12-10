// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IHashSigVerifier} from "../../src/sig/IHashSigVerifier.sol";
import {TargetSumXmss} from "../../src/sig/TargetSumXmss.sol";

/// @notice Benchmark targets for `scripts/bench_sig.py`, one key per deployment.
///         `verify` is the library alone and reverts unless the signature verifies. `consume` and
///         `consumeEncoded` add minimal account-side one-time-leaf enforcement: one storage slot holds
///         `next unused leaf + 1`, initialised to 1 so every accepted signature is a
///         nonzero-to-nonzero `SSTORE`. `consume` keeps `(publicSeed, root)` as immutables and takes
///         the bare signature; `consumeEncoded` keeps only `keccak256(publicSeed || root)` and takes the
///         `IHashSigVerifier` encoding, with the library inlined.
abstract contract TargetSumXmssAccountBase {
    error InvalidSignature();
    error LeafAlreadyUsed();

    bytes32 internal immutable SEED;
    bytes32 internal immutable ROOT;
    bytes32 internal immutable PUBLIC_KEY;
    uint256 internal nextLeafPlusOne = 1;

    constructor(bytes32 publicSeed, bytes32 root) {
        SEED = publicSeed;
        ROOT = root;
        PUBLIC_KEY = TargetSumXmss.publicKey(publicSeed, root);
    }

    function params() internal view virtual returns (TargetSumXmss.Params);

    function nextLeaf() external view returns (uint256) {
        return nextLeafPlusOne - 1;
    }

    function verify(bytes32 publicSeed, bytes32 root, uint256 leafIndex, bytes32 message, bytes calldata signature)
        external
        view
    {
        if (!TargetSumXmss.verify(params(), publicSeed, root, leafIndex, message, signature)) {
            revert InvalidSignature();
        }
    }

    /// @notice Accepts `message` signed under any leaf at or above the next unused one, then retires
    ///         every leaf up to and including `leafIndex`.
    function consume(uint256 leafIndex, bytes32 message, bytes calldata signature) external {
        if (leafIndex < nextLeafPlusOne - 1) revert LeafAlreadyUsed();
        if (!TargetSumXmss.verify(params(), SEED, ROOT, leafIndex, message, signature)) revert InvalidSignature();
        nextLeafPlusOne = leafIndex + 2;
    }

    function consumeEncoded(bytes32 message, bytes calldata signature) external {
        (bool valid, uint256 leafIndex) = TargetSumXmss.verifyEncoded(params(), PUBLIC_KEY, message, signature);
        if (!valid) revert InvalidSignature();
        if (leafIndex < nextLeafPlusOne - 1) revert LeafAlreadyUsed();
        nextLeafPlusOne = leafIndex + 2;
    }
}

/// @notice Parameters fixed at deployment (the `w` sweep); unpacked at run time.
contract TargetSumXmssBench is TargetSumXmssAccountBase {
    TargetSumXmss.Params internal immutable PARAMS;

    constructor(TargetSumXmss.Params p, bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {
        TargetSumXmss.unpack(p);
        PARAMS = p;
    }

    function params() internal view override returns (TargetSumXmss.Params) {
        return PARAMS;
    }
}

/// @notice The named sets as compile-time constants, as an account inlining the library would use them.
contract TargetSumXmssW16H10Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_H10;
    }
}

contract TargetSumXmssW16H14Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_H14;
    }
}

contract TargetSumXmssW16V40H10Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_V40_H10;
    }
}

contract TargetSumXmssW16V40H14Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_V40_H14;
    }
}

contract TargetSumXmssW16V32H10Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_V32_H10;
    }
}

contract TargetSumXmssW16V32H14Bench is TargetSumXmssAccountBase {
    constructor(bytes32 publicSeed, bytes32 root) TargetSumXmssAccountBase(publicSeed, root) {}

    function params() internal pure override returns (TargetSumXmss.Params) {
        return TargetSumXmss.W16_V32_H14;
    }
}

/// @notice The same one-time-leaf account calling a shared `IHashSigVerifier` with `STATICCALL`.
contract TargetSumXmssStaticcallAccountBench {
    error LeafAlreadyUsed();

    IHashSigVerifier internal immutable VERIFIER;
    bytes32 internal immutable PUBLIC_KEY;
    uint256 internal nextLeafPlusOne = 1;

    constructor(IHashSigVerifier verifier, bytes32 publicKey) {
        VERIFIER = verifier;
        PUBLIC_KEY = publicKey;
    }

    function nextLeaf() external view returns (uint256) {
        return nextLeafPlusOne - 1;
    }

    function consumeEncoded(bytes32 message, bytes calldata signature) external {
        uint256 leafIndex = VERIFIER.verify(PUBLIC_KEY, message, signature);
        if (leafIndex < nextLeafPlusOne - 1) revert LeafAlreadyUsed();
        nextLeafPlusOne = leafIndex + 2;
    }
}
