// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title IHashSigVerifier
/// @notice Stateless verifier for a stateful (few-time, leaf-indexed) hash-based signature scheme.
/// @dev `verify` never accepts the same signature for two leaves: the leaf index is bound by the
///      signature itself. The caller MUST still enforce one-time leaf use (e.g. a monotonic next-leaf
///      index); the verifier holds no state.
interface IHashSigVerifier {
    /// @notice Raised by `verify` for any invalid key, signature or encoding.
    error InvalidSignature();

    /// @notice Returns the leaf index `signature` signs `message` under for `publicKey`; reverts
    ///         with `InvalidSignature` otherwise.
    function verify(bytes32 publicKey, bytes32 message, bytes calldata signature)
        external
        view
        returns (uint256 leafIndex);

    /// @notice Merkle tree height h: keys have 2^h one-time leaves, indices 0 .. 2^h - 1.
    function treeHeight() external view returns (uint256);
}
