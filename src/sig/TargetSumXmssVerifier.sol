// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IHashSigVerifier} from "./IHashSigVerifier.sol";
import {TargetSumXmss} from "./TargetSumXmss.sol";

/// @title TargetSumXmssVerifier
/// @notice `IHashSigVerifier` for one `TargetSumXmss` parameter set, fixed at deployment.
/// @dev Public key `keccak256(publicSeed || root)`; signature
///      `publicSeed || root || leafIndex || rho || y_0 .. y_{v-1} || path_0 .. path_{h-1}`, all 32-byte
///      big-endian words, exact length `signatureLength()` (see `TargetSumXmss.verifyEncoded`).
///      Stateless: the caller enforces one-time leaf use.
contract TargetSumXmssVerifier is IHashSigVerifier {
    TargetSumXmss.Params public immutable PARAMS;

    constructor(TargetSumXmss.Params p) {
        TargetSumXmss.unpack(p);
        PARAMS = p;
    }

    /// @inheritdoc IHashSigVerifier
    function verify(bytes32 publicKey, bytes32 message, bytes calldata signature)
        external
        view
        returns (uint256 leafIndex)
    {
        bool valid;
        (valid, leafIndex) = TargetSumXmss.verifyEncoded(PARAMS, publicKey, message, signature);
        if (!valid) revert InvalidSignature();
    }

    /// @inheritdoc IHashSigVerifier
    function treeHeight() external view returns (uint256 height) {
        (,,, height) = TargetSumXmss.unpack(PARAMS);
    }

    /// @notice Exact signature length in bytes: 32 * (4 + v + h).
    function signatureLength() external view returns (uint256) {
        return TargetSumXmss.encodedSignatureLength(PARAMS);
    }

    /// @notice The public key committing to `(publicSeed, root)`.
    function publicKeyOf(bytes32 publicSeed, bytes32 root) external pure returns (bytes32) {
        return TargetSumXmss.publicKey(publicSeed, root);
    }
}
