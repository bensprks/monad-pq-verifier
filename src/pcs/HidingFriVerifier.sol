// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPcsVerifier} from "../interfaces/IPcsVerifier.sol";
import {EF5, KoalaBear5} from "../fields/KoalaBear5.sol";
import {KeccakSponge} from "../crypto/KeccakSponge.sol";
import {PrunedMerkle} from "../crypto/PrunedMerkle.sol";

/// @title HidingFriVerifier
/// @notice Monolithic, PCS-modular Plonky3 FRI opening verifier for Monad over `KoalaBear^5`
///         (`X^5 + X^2 - 1`) with salted native Keccak-256 binary Merkle trees and Fiat-Shamir
///         transcripts. Merkle digests are Keccak-256 or, with `digestBytes < 32`, Keccak-256
///         truncated to its first `digestBytes` bytes (25 bytes keep 100-bit collision resistance,
///         the hash bound of the 100-bit profile). Two pinned layouts:
///         - `HidingFriPcs`: every matrix carries `randomCodewords = 5` random codewords and the
///           committed domain is twice the trace height (`traceDoubling = true`);
///         - `TwoAdicFriPcs` over the same salted trees, for STARKs that hide the trace and quotient
///           themselves (LeanZK, `docs/LEANZK.md`): `randomCodewords = 0`, `traceDoubling = false`.
/// @dev Designed to deploy once per pinned circuit configuration (100-bit or 128-bit proven Johnson
///      profile). Packs per-batch widths/points and fold arities into immutables (zero `SLOAD`s on
///      the hot path), supports fold arities 2/4/8, and enforces batch/commit/query PoW.
contract HidingFriVerifier is IPcsVerifier {
    using KoalaBear5 for EF5;

    uint256 private constant P = KoalaBear5.P;
    uint256 private constant SALT_ELEMS = 5; // 155 bits of leaf salt
    uint256 private constant SALT_BYTES = 20; // SALT_ELEMS * 4 bytes
    uint256 private constant MAX_RANDOM_CODEWORDS = 16;
    uint256 private constant MIN_DIGEST_BYTES = 25; // 200 bits: 100-bit collision resistance

    // Exact KoalaBear inverse constants for Plonky3 `fold_row` (arities 2, 4, 8).
    uint256 private constant INV2 = 0x3f800001;
    uint256 private constant INV4 = 0x5f400001;
    uint256 private constant INV8 = 0x6f200001;
    uint256 private constant FOURTH_ROOT_INV = 0x00feffff; // -g_2 mod P
    uint256 private constant NEG_G3_CUBE = 0x67b1c9b1; // -(g_3^3) mod P
    uint256 private constant NEG_G3 = 0x16cd01b7; // -g_3 mod P

    // Pinned immutable PCS parameters (zero SLOADs during verification).
    uint256 public immutable randomCodewords;
    bool public immutable traceDoubling;
    uint256 public immutable digestBytes;
    uint256 public immutable logTraceHeight;
    uint256 public immutable logBlowup;
    uint256 public immutable logLdeHeight;
    uint256 public immutable logFinalPolyLen;
    uint256 public immutable finalPolyLen;
    uint256 public immutable numQueries;
    uint256 public immutable batchPowBits;
    uint256 public immutable commitPowBits;
    uint256 public immutable queryPowBits;
    uint256 public immutable numBatches;
    uint256 public immutable numRounds;
    uint256 public immutable expectedClaimsBytes;
    uint256 public immutable totalOpenPoints;
    uint256 public immutable maxAlphaLen;

    // Bit-packed immutable arrays: 16 bits/batch for widths (<= 16 batches), 8 bits/batch for points, 4 bits/round for arities.
    uint256 private immutable _packedWidths;
    uint256 private immutable _packedPoints;
    uint256 private immutable _packedLogArities;

    // Domain-separator seeds (read once per verification from storage).
    bytes private _pcsSeed;
    bytes private _friSeed;

    struct Config {
        /// Random codewords appended to every committed matrix: 5 (the `EF5` dimension) for
        /// `HidingFriPcs`, 0 for `TwoAdicFriPcs` over salted trees.
        uint256 randomCodewords;
        /// Whether the committed domain is twice the trace height (`HidingFriPcs`).
        bool traceDoubling;
        /// Merkle digest length in bytes: 32 (Keccak-256), or down to 25 (truncated Keccak-256).
        uint256 digestBytes;
        uint256 logTraceHeight;
        uint256 logBlowup;
        uint256 logFinalPolyLen;
        uint256 numQueries;
        uint256 batchPowBits;
        uint256 commitPowBits;
        uint256 queryPowBits;
        uint256[] publicWidths;
        uint256[] numPoints;
        uint256[] logArities;
        bytes pcsSeed;
        bytes friSeed;
    }

    constructor(Config memory cfg) {
        uint256 nBatches = cfg.publicWidths.length;
        uint256 nRounds = cfg.logArities.length;
        if (cfg.numQueries == 0 || cfg.logBlowup == 0 || nBatches == 0 || nBatches > 16 || nRounds > 64) {
            revert InvalidProof();
        }
        if (nBatches != cfg.numPoints.length || cfg.randomCodewords > MAX_RANDOM_CODEWORDS) revert InvalidProof();
        if (cfg.digestBytes < MIN_DIGEST_BYTES || cfg.digestBytes > 32) revert InvalidProof();

        uint256 ldeH = cfg.logTraceHeight + (cfg.traceDoubling ? 1 : 0) + cfg.logBlowup;
        uint256 finalH = cfg.logBlowup + cfg.logFinalPolyLen;
        if (ldeH > 24 || ldeH < finalH) revert InvalidProof();

        uint256 aritySum = 0;
        uint256 pArities = 0;
        for (uint256 r = 0; r < nRounds; ++r) {
            uint256 la = cfg.logArities[r];
            if (la == 0 || la > 3) revert InvalidProof();
            aritySum += la;
            pArities |= la << (r * 4);
        }
        if (aritySum != ldeH - finalH) revert InvalidProof();

        uint256 claimsLen = 0;
        uint256 ptsTotal = 0;
        uint256 alphaTotal = 0;
        uint256 pWidths = 0;
        uint256 pPoints = 0;
        for (uint256 b = 0; b < nBatches; ++b) {
            uint256 w = cfg.publicWidths[b];
            uint256 np = cfg.numPoints[b];
            if (np == 0 || np > 255 || w > 65535) revert InvalidProof();
            pWidths |= w << (b * 16);
            pPoints |= np << (b * 8);
            ptsTotal += np;
            claimsLen += np * (1 + w) * 20;
            alphaTotal += np * (w + cfg.randomCodewords);
        }

        randomCodewords = cfg.randomCodewords;
        traceDoubling = cfg.traceDoubling;
        digestBytes = cfg.digestBytes;
        logTraceHeight = cfg.logTraceHeight;
        logBlowup = cfg.logBlowup;
        logLdeHeight = ldeH;
        logFinalPolyLen = cfg.logFinalPolyLen;
        finalPolyLen = 1 << cfg.logFinalPolyLen;
        numQueries = cfg.numQueries;
        batchPowBits = cfg.batchPowBits;
        commitPowBits = cfg.commitPowBits;
        queryPowBits = cfg.queryPowBits;
        numBatches = nBatches;
        numRounds = nRounds;
        expectedClaimsBytes = claimsLen;
        totalOpenPoints = ptsTotal;
        maxAlphaLen = alphaTotal;
        _packedWidths = pWidths;
        _packedPoints = pPoints;
        _packedLogArities = pArities;
        _pcsSeed = cfg.pcsSeed;
        _friSeed = cfg.friSeed;
    }

    /// @dev Keeps the first `digestBytes` bytes of a word.
    function _digestMask() private view returns (bytes32) {
        return bytes32(~((uint256(1) << (8 * (32 - digestBytes))) - 1));
    }

    function _publicWidth(uint256 b) private view returns (uint256) {
        return (_packedWidths >> (b * 16)) & 0xffff;
    }

    function _batchPoints(uint256 b) private view returns (uint256) {
        return (_packedPoints >> (b * 8)) & 0xff;
    }

    function _roundLogArity(uint256 r) private view returns (uint256) {
        return (_packedLogArities >> (r * 4)) & 0xf;
    }

    /// @inheritdoc IPcsVerifier
    function verifyOpening(
        bytes32 transcriptState,
        bytes32[] calldata commitments,
        bytes calldata claims,
        bytes calldata proof
    ) external view override {
        if (commitments.length != numBatches || claims.length != expectedClaimsBytes) {
            revert InvalidProof();
        }

        uint256 claimsBase;
        uint256 proofBase;
        uint256 proofEnd;
        assembly ("memory-safe") {
            claimsBase := claims.offset
            proofBase := proof.offset
            proofEnd := add(proof.offset, proof.length)
        }

        // Canonical `< P` SWAR check across all claims (points + public evaluations).
        KoalaBear5.checkCalldataFieldsLE(claimsBase, claims.length);

        bytes memory pcsSeed = _pcsSeed;
        bytes memory friSeed = _friSeed;
        KeccakSponge.State memory sponge = KeccakSponge.init(
            transcriptState,
            64 + pcsSeed.length + friSeed.length + claims.length + totalOpenPoints * randomCodewords * 20
                + finalPolyLen * 20 + numRounds * 36 + 256
        );
        KeccakSponge.observeBytes(sponge, pcsSeed);

        uint256 cursor = proofBase;
        EF5[] memory openZ = new EF5[](totalOpenPoints);
        uint256[] memory claimValOff = new uint256[](totalOpenPoints);
        uint256[] memory randValOff = new uint256[](totalOpenPoints);

        // 1. Absorb claimed public + hiding random-codeword evaluations in exact Plonky3 order.
        {
            uint256 randBytes = randomCodewords * 20;
            uint256 cOff = claimsBase;
            uint256 ptIdx = 0;
            uint256 nb = numBatches;
            for (uint256 b = 0; b < nb;) {
                uint256 pubBytes = _publicWidth(b) * 20;
                uint256 np = _batchPoints(b);
                for (uint256 p = 0; p < np;) {
                    openZ[ptIdx] = KoalaBear5.loadCalldataMontLE(cOff);
                    cOff += 20;
                    claimValOff[ptIdx] = cOff;
                    KeccakSponge.observeCalldata(sponge, cOff, pubBytes);
                    cOff += pubBytes;

                    if (cursor + randBytes > proofEnd) revert InvalidProof();
                    KoalaBear5.checkCalldataFieldsLE(cursor, randBytes);
                    randValOff[ptIdx] = cursor;
                    KeccakSponge.observeCalldata(sponge, cursor, randBytes);
                    cursor += randBytes;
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

        // 2. Batch PoW + batching challenge `alpha`.
        if (cursor + 4 > proofEnd) revert InvalidProof();
        KeccakSponge.checkPow(sponge, batchPowBits, cursor);
        cursor += 4;
        EF5 alpha = KeccakSponge.sampleEF5(sponge);

        // 3. FRI commit phase: seed, round commitments, commit PoW, folding challenges `betas`.
        KeccakSponge.observeBytes(sponge, friSeed);
        bytes32[] memory roundRoots = new bytes32[](numRounds);
        EF5[] memory betas = new EF5[](numRounds);
        uint256 dBytes = digestBytes;
        bytes32 dMask = _digestMask();
        for (uint256 r = 0; r < numRounds;) {
            if (cursor + dBytes + 4 > proofEnd) revert InvalidProof();
            bytes32 root;
            assembly ("memory-safe") {
                root := and(calldataload(cursor), dMask)
            }
            roundRoots[r] = root;
            KeccakSponge.observeDigest(sponge, root, dBytes);
            cursor += dBytes;

            KeccakSponge.checkPow(sponge, commitPowBits, cursor);
            cursor += 4;
            betas[r] = KeccakSponge.sampleEF5(sponge);
            unchecked {
                ++r;
            }
        }

        // 4. Final polynomial.
        uint256 finalPolyBytes = finalPolyLen * 20;
        if (cursor + finalPolyBytes > proofEnd) revert InvalidProof();
        KoalaBear5.checkCalldataFieldsLE(cursor, finalPolyBytes);
        KeccakSponge.observeCalldata(sponge, cursor, finalPolyBytes);
        EF5[] memory finalPoly = new EF5[](finalPolyLen);
        for (uint256 i = 0; i < finalPolyLen;) {
            finalPoly[i] = KoalaBear5.loadCalldataMontLE(cursor + i * 20);
            unchecked {
                ++i;
            }
        }
        cursor += finalPolyBytes;

        // 5. Query PoW + query indices.
        if (cursor + 4 > proofEnd) revert InvalidProof();
        KeccakSponge.checkPow(sponge, queryPowBits, cursor);
        cursor += 4;
        uint256 nq = numQueries;
        uint256[] memory indices = new uint256[](nq);
        for (uint256 q = 0; q < nq;) {
            indices[q] = KeccakSponge.sampleBits(sponge, logLdeHeight);
            unchecked {
                ++q;
            }
        }

        // 6. Verify input batch Merkle openings (Section 6) and record authenticated row offsets.
        uint256[] memory rowOffsets = new uint256[](numBatches * nq);
        cursor = _verifyInputBatches(commitments, indices, rowOffsets, cursor, proofEnd);

        // 7. Compute DEEP-ALI reduced openings per query using one batched inversion.
        EF5[] memory folded = _computeReducedOpenings(alpha, openZ, claimValOff, randValOff, indices, rowOffsets);

        // 8. Walk FRI folding rounds, authenticate reconstructed rows via PrunedMerkle (Section 7).
        cursor = _verifyFriRounds(folded, indices, roundRoots, betas, cursor, proofEnd);

        // 9. Exact calldata length check (rejects trailing bytes).
        if (cursor != proofEnd) revert InvalidProof();

        // 10. Check final folded evaluation against `finalPoly(x_final)` for every query.
        uint256 gLde = _twoAdicGenerator(logLdeHeight);
        for (uint256 q = 0; q < nq;) {
            uint256 xFinal = KoalaBear5.powBase(gLde, _reverseBits(indices[q], logLdeHeight));
            EF5 polyEval = _hornerBase(finalPoly, xFinal);
            if (EF5.unwrap(polyEval) != EF5.unwrap(folded[q])) revert InvalidProof();
            unchecked {
                ++q;
            }
        }
    }

    function _verifyInputBatches(
        bytes32[] calldata commitments,
        uint256[] memory indices,
        uint256[] memory rowOffsets,
        uint256 cursor,
        uint256 proofEnd
    ) private view returns (uint256) {
        uint256 nq = numQueries;
        uint256 nb = numBatches;
        uint256 dBytes = digestBytes;
        bytes32 dMask = _digestMask();
        bytes32[] memory leafHashes = new bytes32[](nq);
        uint256 scratch;
        assembly ("memory-safe") {
            scratch := mload(0x40)
        }

        for (uint256 b = 0; b < nb;) {
            uint256 rowAndSaltBytes = (_publicWidth(b) + randomCodewords) * 4 + SALT_BYTES;
            uint256 batchRowsBytes = nq * rowAndSaltBytes;
            if (cursor + batchRowsBytes + 2 > proofEnd) revert InvalidProof();

            assembly ("memory-safe") {
                if lt(mload(0x40), add(scratch, add(rowAndSaltBytes, 32))) {
                    mstore(0x40, add(scratch, and(add(rowAndSaltBytes, 63), not(31))))
                }
            }

            KoalaBear5.checkCalldataFieldsLE(cursor, batchRowsBytes);

            uint256 baseRowIdx = b * nq;
            for (uint256 q = 0; q < nq;) {
                uint256 off = cursor + q * rowAndSaltBytes;
                rowOffsets[baseRowIdx + q] = off;
                bytes32 h;
                assembly ("memory-safe") {
                    calldatacopy(scratch, off, rowAndSaltBytes)
                    h := and(keccak256(scratch, rowAndSaltBytes), dMask)
                }
                leafHashes[q] = h;
                unchecked {
                    ++q;
                }
            }
            cursor += batchRowsBytes;

            uint256 nSibs;
            assembly ("memory-safe") {
                nSibs := shr(240, calldataload(cursor))
            }
            cursor += 2;
            uint256 sibBytes = nSibs * dBytes;
            if (cursor + sibBytes > proofEnd) revert InvalidProof();

            PrunedMerkle.verify(indices, leafHashes, commitments[b], logLdeHeight, cursor, nSibs, dBytes);
            cursor += sibBytes;
            unchecked {
                ++b;
            }
        }
        return cursor;
    }

    function _computeReducedOpenings(
        EF5 alpha,
        EF5[] memory openZ,
        uint256[] memory claimValOff,
        uint256[] memory randValOff,
        uint256[] memory indices,
        uint256[] memory rowOffsets
    ) private view returns (EF5[] memory reduced) {
        uint256 nq = numQueries;
        uint256 nb = numBatches;
        uint256 nPts = totalOpenPoints;
        uint256 rc = randomCodewords;

        // Precompute powers of `alpha` once.
        EF5[] memory alphaPow = new EF5[](maxAlphaLen);
        EF5 cur = KoalaBear5.ONE;
        for (uint256 i = 0; i < maxAlphaLen;) {
            alphaPow[i] = cur;
            cur = cur.mul(alpha);
            unchecked {
                ++i;
            }
        }

        // Precompute `sum_i alpha^(off + i) * p_i(z)` once per opening point (shared across all queries).
        EF5[] memory sumAtZ = new EF5[](nPts);
        uint256[] memory ladderOff = new uint256[](nPts);
        {
            uint256 ptIdx = 0;
            uint256 alphaOff = 0;
            for (uint256 b = 0; b < nb;) {
                uint256 pubW = _publicWidth(b);
                uint256 np = _batchPoints(b);
                for (uint256 p = 0; p < np;) {
                    ladderOff[ptIdx] = alphaOff;
                    EF5 acc = KoalaBear5.ZERO;
                    uint256 cOff = claimValOff[ptIdx];
                    for (uint256 c = 0; c < pubW;) {
                        EF5 v = KoalaBear5.loadCalldataMontLE(cOff + c * 20);
                        acc = acc.add(alphaPow[alphaOff + c].mul(v));
                        unchecked {
                            ++c;
                        }
                    }
                    uint256 rOff = randValOff[ptIdx];
                    for (uint256 c = 0; c < rc;) {
                        EF5 v = KoalaBear5.loadCalldataMontLE(rOff + c * 20);
                        acc = acc.add(alphaPow[alphaOff + pubW + c].mul(v));
                        unchecked {
                            ++c;
                        }
                    }
                    sumAtZ[ptIdx] = acc;
                    alphaOff += pubW + rc;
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

        // Batch-invert every `(z - x_q)` denominator across all queries and opening points in one `inv`.
        uint256 gLde = _twoAdicGenerator(logLdeHeight);
        EF5[] memory denoms = new EF5[](nq * nPts);
        for (uint256 q = 0; q < nq;) {
            uint256 xq =
                mulmod(KoalaBear5.GENERATOR, KoalaBear5.powBase(gLde, _reverseBits(indices[q], logLdeHeight)), P);
            uint256 baseIdx = q * nPts;
            for (uint256 ptIdx = 0; ptIdx < nPts;) {
                EF5 d = openZ[ptIdx].subBase(xq);
                if (EF5.unwrap(d) == 0) revert InvalidProof();
                denoms[baseIdx + ptIdx] = d;
                unchecked {
                    ++ptIdx;
                }
            }
            unchecked {
                ++q;
            }
        }
        KoalaBear5.batchInv(denoms);

        // Compute `baseRowDot = sum_{i=0..fullW-1} alpha^i * row[i]` ONCE per (batch, query),
        // then scale by `alphaPow[ladderOff[ptIdx]]` for each opening point `p` of that batch!
        reduced = new EF5[](nq);
        for (uint256 q = 0; q < nq;) {
            EF5 ro = KoalaBear5.ZERO;
            uint256 ptIdx = 0;
            uint256 baseIdx = q * nPts;
            for (uint256 b = 0; b < nb;) {
                uint256 fullW = _publicWidth(b) + rc;
                EF5 baseDot = _dotAlpha0WithBaseRow(alphaPow, rowOffsets[b * nq + q], fullW);
                uint256 np = _batchPoints(b);
                for (uint256 p = 0; p < np;) {
                    uint256 off = ladderOff[ptIdx];
                    EF5 rowDot = off == 0 ? baseDot : baseDot.mul(alphaPow[off]);
                    EF5 diff = sumAtZ[ptIdx].sub(rowDot);
                    ro = ro.add(diff.mul(denoms[baseIdx + ptIdx]));
                    unchecked {
                        ++ptIdx;
                        ++p;
                    }
                }
                unchecked {
                    ++b;
                }
            }
            reduced[q] = ro;
            unchecked {
                ++q;
            }
        }
    }

    /// @dev Computes `R_INV * sum_{i=0..width-1} alphaPow[i] * rawMontLE[i]` in chunks of 8 elements per
    ///      `calldataload` with one SWAR byte-swap per word and one `mulmod(..., R_INV, P)` per lane at the end.
    function _dotAlpha0WithBaseRow(EF5[] memory alphaPow, uint256 rowCdOff, uint256 width)
        private
        pure
        returns (EF5 res)
    {
        assembly ("memory-safe") {
            let a0 := 0
            let a1 := 0
            let a2 := 0
            let a3 := 0
            let a4 := 0
            let apPtr := add(alphaPow, 32)
            let m48 := 0xffffffffffff
            let bs8 := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let bs16 := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff

            let i := 0
            for {} lt(i, width) {} {
                let w := calldataload(add(rowCdOff, shl(2, i)))
                w := or(shl(8, and(w, bs8)), and(shr(8, w), bs8))
                w := or(shl(16, and(w, bs16)), and(shr(16, w), bs16))

                let chunk := sub(width, i)
                if gt(chunk, 8) { chunk := 8 }
                for { let j := 0 } lt(j, chunk) { j := add(j, 1) } {
                    let v := and(shr(sub(224, shl(5, j)), w), 0xffffffff)
                    let ap := mload(add(apPtr, shl(5, add(i, j))))
                    a0 := add(a0, mul(and(ap, m48), v))
                    a1 := add(a1, mul(and(shr(48, ap), m48), v))
                    a2 := add(a2, mul(and(shr(96, ap), m48), v))
                    a3 := add(a3, mul(and(shr(144, ap), m48), v))
                    a4 := add(a4, mul(shr(192, ap), v))
                }
                i := add(i, chunk)
            }

            let pMod := 0x7f000001
            let rInv := 0x3f010000
            res := or(
                or(
                    or(mulmod(a0, rInv, pMod), shl(48, mulmod(a1, rInv, pMod))),
                    or(shl(96, mulmod(a2, rInv, pMod)), shl(144, mulmod(a3, rInv, pMod)))
                ),
                shl(192, mulmod(a4, rInv, pMod))
            )
        }
    }

    function _verifyFriRounds(
        EF5[] memory folded,
        uint256[] memory indices,
        bytes32[] memory roundRoots,
        EF5[] memory betas,
        uint256 cursor,
        uint256 proofEnd
    ) private view returns (uint256) {
        uint256 nq = numQueries;
        uint256 nr = numRounds;
        uint256 dBytes = digestBytes;
        bytes32 dMask = _digestMask();
        bytes32[] memory leafHashes = new bytes32[](nq);
        uint256 scratch;
        assembly ("memory-safe") {
            scratch := mload(0x40)
            mstore(0x40, add(scratch, 256))
        }

        EF5[8] memory row;
        uint256 logCurHeight = logLdeHeight;
        for (uint256 r = 0; r < nr;) {
            uint256 logArity = _roundLogArity(r);
            uint256 arity = 1 << logArity;
            uint256 logFoldedHeight = logCurHeight - logArity;
            uint256 entryBytes = (arity - 1) * 20 + SALT_BYTES;
            uint256 allEntriesBytes = nq * entryBytes;
            if (cursor + allEntriesBytes + 2 > proofEnd) revert InvalidProof();

            KoalaBear5.checkCalldataFieldsLE(cursor, allEntriesBytes);

            uint256 gCur = _twoAdicGenerator(logCurHeight);
            uint256 order = 1 << logCurHeight;
            EF5 beta = betas[r];
            uint256 leafBytes = arity * 20 + SALT_BYTES;

            for (uint256 q = 0; q < nq;) {
                uint256 idx = indices[q];
                uint256 pos = idx & (arity - 1);
                uint256 groupIdx = idx >> logArity;
                indices[q] = groupIdx;

                uint256 entryOff = cursor + q * entryBytes;
                uint256 sibIdx = 0;
                for (uint256 j = 0; j < arity;) {
                    if (j == pos) {
                        row[j] = folded[q];
                        KoalaBear5.storeMontLE(scratch + j * 20, folded[q]);
                    } else {
                        uint256 sOff = entryOff + sibIdx * 20;
                        row[j] = KoalaBear5.loadCalldataMontLE(sOff);
                        assembly ("memory-safe") {
                            calldatacopy(add(scratch, mul(j, 20)), sOff, 20)
                        }
                        unchecked {
                            ++sibIdx;
                        }
                    }
                    unchecked {
                        ++j;
                    }
                }
                uint256 saltOff = entryOff + (arity - 1) * 20;
                bytes32 lh;
                assembly ("memory-safe") {
                    calldatacopy(add(scratch, mul(arity, 20)), saltOff, SALT_BYTES)
                    lh := and(keccak256(scratch, leafBytes), dMask)
                }
                leafHashes[q] = lh;

                folded[q] = _foldRow(groupIdx, logFoldedHeight, logArity, gCur, order, beta, row);
                unchecked {
                    ++q;
                }
            }
            cursor += allEntriesBytes;

            uint256 nSibs;
            assembly ("memory-safe") {
                nSibs := shr(240, calldataload(cursor))
            }
            cursor += 2;
            uint256 sibBytes = nSibs * dBytes;
            if (cursor + sibBytes > proofEnd) revert InvalidProof();

            PrunedMerkle.verify(indices, leafHashes, roundRoots[r], logFoldedHeight, cursor, nSibs, dBytes);
            cursor += sibBytes;
            logCurHeight = logFoldedHeight;
            unchecked {
                ++r;
            }
        }
        return cursor;
    }

    function _foldRow(
        uint256 groupIdx,
        uint256 logFoldedHeight,
        uint256 logArity,
        uint256 gCur,
        uint256 order,
        EF5 beta,
        EF5[8] memory row
    ) private pure returns (EF5) {
        uint256 revPower = _reverseBits(groupIdx, logFoldedHeight);
        uint256 invStart = revPower == 0 ? 1 : KoalaBear5.powBase(gCur, order - revPower);

        if (logArity == 1) {
            EF5 sum = row[0].add(row[1]).mulBase(INV2);
            EF5 diff = row[0].sub(row[1]).mul(beta).mulBase(mulmod(INV2, invStart, P));
            return sum.add(diff);
        }

        EF5 x = beta.mulBase(invStart);
        if (logArity == 2) {
            (EF5 c0, EF5 c1, EF5 c2, EF5 c3) = _ifft4(row[0], row[1], row[2], row[3]);
            EF5 acc = c3.mul(x).add(c2).mul(x).add(c1).mul(x).add(c0);
            return acc.mulBase(INV4);
        }

        (EF5 b0, EF5 b1, EF5 b2, EF5 b3) = _ifft4(row[0], row[1], row[2], row[3]);
        (EF5 b4, EF5 b5, EF5 b6, EF5 b7) = _ifft4(row[4], row[5], row[6], row[7]);
        EF5 t1 = b5.mulBase(NEG_G3_CUBE);
        EF5 t2 = b6.mulBase(FOURTH_ROOT_INV);
        EF5 t3 = b7.mulBase(NEG_G3);

        EF5 acc8 = b3.sub(t3);
        acc8 = acc8.mul(x).add(b2.sub(t2));
        acc8 = acc8.mul(x).add(b1.sub(t1));
        acc8 = acc8.mul(x).add(b0.sub(b4));
        acc8 = acc8.mul(x).add(b3.add(t3));
        acc8 = acc8.mul(x).add(b2.add(t2));
        acc8 = acc8.mul(x).add(b1.add(t1));
        acc8 = acc8.mul(x).add(b0.add(b4));
        return acc8.mulBase(INV8);
    }

    function _ifft4(EF5 y0, EF5 y2, EF5 y1, EF5 y3) private pure returns (EF5 c0, EF5 c1, EF5 c2, EF5 c3) {
        EF5 a0 = y0.add(y2);
        EF5 a1 = y0.sub(y2);
        EF5 a2 = y1.add(y3);
        EF5 a3 = y1.sub(y3).mulBase(FOURTH_ROOT_INV);
        c0 = a0.add(a2);
        c1 = a1.add(a3);
        c2 = a0.sub(a2);
        c3 = a1.sub(a3);
    }

    function _hornerBase(EF5[] memory coeffs, uint256 x) private pure returns (EF5 acc) {
        acc = KoalaBear5.ZERO;
        for (uint256 i = coeffs.length; i > 0;) {
            unchecked {
                --i;
            }
            acc = acc.mulBase(x).add(coeffs[i]);
        }
    }

    function _reverseBits(uint256 x, uint256 bitLen) private pure returns (uint256 r) {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, bitLen) { i := add(i, 1) } {
                r := or(shl(1, r), and(x, 1))
                x := shr(1, x)
            }
        }
    }

    /// @dev Precomputed KoalaBear two-adic generators (order 2^k, k = 0..24), matching Plonky3.
    function _twoAdicGenerator(uint256 k) private pure returns (uint256) {
        if (k == 0) return 0x00000001;
        if (k == 1) return 0x7f000000;
        if (k == 2) return 0x7e010002;
        if (k == 3) return 0x6832fe4a;
        if (k == 4) return 0x08dbd69c;
        if (k == 5) return 0x0a28f031;
        if (k == 6) return 0x5c4a5b99;
        if (k == 7) return 0x29b75a80;
        if (k == 8) return 0x17668b8a;
        if (k == 9) return 0x27ad539b;
        if (k == 10) return 0x334d48c7;
        if (k == 11) return 0x7744959c;
        if (k == 12) return 0x768fc6fa;
        if (k == 13) return 0x303964b2;
        if (k == 14) return 0x3e687d4d;
        if (k == 15) return 0x45a60e61;
        if (k == 16) return 0x6e2f4d7a;
        if (k == 17) return 0x163bd499;
        if (k == 18) return 0x6c4a8a45;
        if (k == 19) return 0x143ef899;
        if (k == 20) return 0x514ddcad;
        if (k == 21) return 0x484ef19b;
        if (k == 22) return 0x205d63c3;
        if (k == 23) return 0x68e7dd49;
        if (k == 24) return 0x6ac49f88;
        revert InvalidProof();
    }
}
