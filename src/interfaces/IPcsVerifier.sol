// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.30;

/// @title IPcsVerifier
/// @notice Minimal Polynomial Commitment Scheme (PCS) verification interface.
/// @dev Decouples polynomial opening verification (Hiding FRI today; leanPCS / EIP-8288
///      in the future) from application-specific AIR / PIOP constraint checks.
///      Implementations MUST:
///      - Reject any non-canonical field element (`x >= p`) in proof calldata, including
///        proof-of-work witnesses and opened Merkle rows.
///      - Reject trailing or truncated calldata so proofs have a unique canonical encoding.
///      - Keep execution gas tightly bounded across random proofs (Monad charges `gas_limit`).
interface IPcsVerifier {
    /// @notice Raised when a proof fails any cryptographic, structural, or canonical-encoding check.
    error InvalidProof();

    /// @notice Verifies a batched PCS opening proof against committed roots and claimed evaluations.
    /// @dev Reverts with `InvalidProof()` (or a more specific custom error) on any failure.
    ///      `commitments` and `claims` are encoded according to the pinned PCS configuration.
    /// @param transcriptState Sponge state after the outer PIOP has absorbed public inputs,
    ///        commitments, and out-of-domain evaluations.
    /// @param commitments Merkle roots of the committed polynomial matrices (32-byte Keccak-256 digests).
    /// @param claims Encoded evaluation claims `(point, value)` produced by the outer PIOP.
    /// @param proof Raw packed PCS opening proof bytes (no ABI padding).
    function verifyOpening(
        bytes32 transcriptState,
        bytes32[] calldata commitments,
        bytes calldata claims,
        bytes calldata proof
    ) external view;
}
