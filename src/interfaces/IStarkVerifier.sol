// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title IStarkVerifier
/// @notice Minimal application-facing verifier interface for pinned STARK circuits on Monad.
/// @dev Each application deploys an immutable verifier instance pinning its AIR constraints,
///      public-input schema, domain sizes, and security parameters.
interface IStarkVerifier {
    /// @notice Raised when proof verification fails or public inputs are malformed / non-canonical.
    error InvalidProof();

    /// @notice Verifies a full-zero-knowledge proof for the given public inputs.
    /// @dev Reverts with `InvalidProof()` or a more specific field/PCS custom error
    ///      (`NonCanonicalFieldElement()`, `InvalidProofOfWork()`, `InvalidMerkleProof()`) on any
    ///      invalid proof, non-canonical field element, or wrong calldata length.
    /// @param publicInputs Canonical KoalaBear base-field elements (`< P`) bound to the statement.
    /// @param proof Raw packed proof bytes.
    function verify(uint32[] calldata publicInputs, bytes calldata proof) external view;

    /// @notice Returns the domain-separated identifier of the pinned circuit and security configuration.
    function configHash() external view returns (bytes32);
}
