// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPcsVerifier} from "../interfaces/IPcsVerifier.sol";
import {EF5, KoalaBear5} from "../fields/KoalaBear5.sol";
import {HidingFriCore} from "./HidingFriCore.sol";

/// @title HidingFriVerifier
/// @notice Monolithic, PCS-modular Plonky3 `HidingFriPcs` opening verifier for Monad over
///         `KoalaBear^5` (`X^5 + X^2 - 1`) with native 32-byte Keccak-256 binary Merkle trees and
///         Fiat-Shamir transcripts.
/// @dev Thin `IPcsVerifier` leaf over `HidingFriCore`. STARK verifiers (`UniStarkVerifier`) inherit
///      `HidingFriCore` directly so `IStarkVerifier` stays decoupled from `IPcsVerifier`.
contract HidingFriVerifier is HidingFriCore, IPcsVerifier {
    constructor(Config memory cfg) HidingFriCore(cfg) {}

    /// @inheritdoc IPcsVerifier
    function verifyOpening(
        bytes32 transcriptState,
        bytes32[] calldata commitments,
        bytes calldata claims,
        bytes calldata proof
    ) external view override {
        if (commitments.length != numCommitments || claims.length != expectedClaimsBytes) {
            revert InvalidProof();
        }

        uint256 claimsBase;
        uint256 commitmentsOff;
        uint256 proofBase;
        uint256 proofEnd;
        assembly ("memory-safe") {
            claimsBase := claims.offset
            commitmentsOff := commitments.offset
            proofBase := proof.offset
            proofEnd := add(proof.offset, proof.length)
        }

        // Canonical `< P` SWAR check across all claims (points + public evaluations).
        KoalaBear5.checkCalldataFieldsLE(claimsBase, claims.length);

        // Claims: per matrix, per opening point, the point followed by its claimed values.
        EF5[] memory openZ = new EF5[](totalOpenPoints);
        uint256[] memory claimValOff = new uint256[](totalOpenPoints);
        {
            uint256 cOff = claimsBase;
            uint256 ptIdx = 0;
            uint256 nb = numBatches;
            for (uint256 b = 0; b < nb;) {
                uint256 pubBytes = _publicWidth(b) * 20;
                uint256 np = _batchPoints(b);
                for (uint256 p = 0; p < np;) {
                    openZ[ptIdx] = KoalaBear5.readCalldataCanonicalLE(cOff);
                    claimValOff[ptIdx] = cOff + 20;
                    cOff += 20 + pubBytes;
                    unchecked {
                        ++ptIdx;
                        ++p;
                    }
                }
                unchecked {
                    ++b;
                }
            }
        }
        _verifyOpening(transcriptState, commitmentsOff, openZ, claimValOff, proofBase, proofEnd);
    }
}
