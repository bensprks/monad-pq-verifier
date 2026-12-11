// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(require-revert-in-loop)
// Bounded proof-verification loops intentionally revert on malformed proofs.
import {EF5, KoalaBear5, M48} from "../fields/KoalaBear5.sol";
import {FriFold} from "./FriFold.sol";
import {KeccakSponge} from "../crypto/KeccakSponge.sol";
import {PrunedMerkle} from "../crypto/PrunedMerkle.sol";
import {LibSort} from "solady/utils/LibSort.sol";

/// @title HidingFriCore
/// @notice Monolithic, PCS-modular Plonky3 `HidingFriPcs` verifier for Monad over `KoalaBear^5`
///         (`X^5 + X^2 - 1`) with native Keccak-256 binary Merkle trees and Fiat-Shamir transcripts.
/// @dev Designed to deploy once per pinned circuit configuration (100-bit or 128-bit proven Johnson
///      profile). Packs per-batch widths/points and fold arities into immutables (zero `SLOAD`s on
///      the hot path), supports fold arities 2/4/8, and enforces batch/commit/query PoW.
abstract contract HidingFriCore {
    using KoalaBear5 for EF5;

    uint256 private constant P = 0x7f000001; // KoalaBear5.P (a literal so inline assembly can use it)
    uint256 private constant SALT_ELEMS = 8; // 248 bits of leaf salt (QROM HVZK salt floor > 2^110 queries)
    uint256 private constant SALT_BYTES = 32; // SALT_ELEMS * 4 bytes
    uint256 private constant RANDOM_CODEWORDS = 5; // EF5 dimension

    /// @dev `g_3^t` (8th roots of unity) for t = 0..7, 32 bits each, t = 0 in the lowest bits.
    uint256 private constant OMEGA8_POWERS = 0x67b1c9b100feffff16cd01b77f000000174e36507e0100026832fe4a00000001;

    // Pinned immutable PCS parameters (zero SLOADs during verification).
    uint256 public immutable logTraceHeight;
    uint256 public immutable logBlowup;
    uint256 public immutable logLdeHeight;
    uint256 public immutable logFinalPolyLen;
    uint256 public immutable finalPolyLen;
    uint256 public immutable numQueries;
    uint256 public immutable batchPowBits;
    uint256 public immutable commitPowBits;
    uint256 public immutable queryPowBits;
    uint256 public immutable numBatches; // committed matrices, across all commitments
    uint256 public immutable numCommitments;
    uint256 public immutable numRounds;
    uint256 public immutable expectedClaimsBytes;
    uint256 public immutable totalOpenPoints;
    uint256 public immutable maxAlphaLen;

    // Bit-packed immutable arrays: 16 bits/batch for widths (<= 16 batches), 8 bits/batch for points,
    // 8 bits/commitment for matrices per commitment, 4 bits/round for arities.
    uint256 private immutable _packedWidths;
    uint256 private immutable _packedPoints;
    uint256 private immutable _packedGroups;
    uint256 private immutable _packedLogArities;

    // Domain-separator seeds (read once per verification from storage).
    bytes private _pcsSeed;
    bytes private _friSeed;

    /// @dev Per-query state, in ascending order of the sampled index (ties broken by query position).
    struct Queries {
        uint256[] idx; // leaf index in the current tree (shifted right by each FRI fold)
        uint256[] slot; // position `q` of the query in the proof (its rows sit at `q * rowBytes`)
        uint256[] rev; // reverse_bits(sampled index, logLdeHeight)
        EF5[] val; // reduced opening, then folded value, in Montgomery form (`R * value`)
        uint256 frontier; // Merkle walk buffer: `numQueries + 1` (index, digest) pairs
        uint256 powTable; // `_buildPowTable(logLdeHeight)`
    }

    struct Config {
        uint256 logTraceHeight;
        uint256 logBlowup;
        uint256 logFinalPolyLen;
        uint256 numQueries;
        uint256 batchPowBits;
        uint256 commitPowBits;
        uint256 queryPowBits;
        uint256[] publicWidths; // per matrix
        uint256[] numPoints; // per matrix
        uint256[] matricesPerCommitment; // consecutive matrices sharing one Merkle commitment
        uint256[] logArities;
        bytes pcsSeed;
        bytes friSeed;
    }

    constructor(Config memory cfg) {
        uint256 nBatches = cfg.publicWidths.length;
        uint256 nRounds = cfg.logArities.length;
        if (
            cfg.numQueries == 0 || cfg.logBlowup == 0 || nBatches == 0 || nBatches > 16 || nRounds > 64
                || cfg.batchPowBits > 30 || cfg.commitPowBits > 30 || cfg.queryPowBits > 30
        ) {
            _revertInvalidProof();
        }
        if (nBatches != cfg.numPoints.length) _revertInvalidProof();

        // All matrices of one commitment share a leaf: each matrix's row followed by its own salt.
        uint256 nCommits = cfg.matricesPerCommitment.length;
        if (nCommits == 0 || nCommits > nBatches) _revertInvalidProof();
        uint256 matrixTotal = 0;
        uint256 pGroups = 0;
        for (uint256 c = 0; c < nCommits; ++c) {
            uint256 m = cfg.matricesPerCommitment[c];
            if (m == 0) _revertInvalidProof();
            matrixTotal += m;
            pGroups |= m << (c * 8);
        }
        if (matrixTotal != nBatches) _revertInvalidProof();

        uint256 ldeH = cfg.logTraceHeight + 1 + cfg.logBlowup;
        uint256 finalH = cfg.logBlowup + cfg.logFinalPolyLen;
        if (ldeH > 24 || ldeH < finalH) _revertInvalidProof();

        uint256 aritySum = 0;
        uint256 pArities = 0;
        for (uint256 r = 0; r < nRounds; ++r) {
            uint256 la = cfg.logArities[r];
            if (la == 0 || la > 3) _revertInvalidProof();
            aritySum += la;
            pArities |= la << (r * 4);
        }
        if (aritySum != ldeH - finalH) _revertInvalidProof();

        uint256 claimsLen = 0;
        uint256 ptsTotal = 0;
        uint256 alphaTotal = 0;
        uint256 pWidths = 0;
        uint256 pPoints = 0;
        for (uint256 b = 0; b < nBatches; ++b) {
            uint256 w = cfg.publicWidths[b];
            uint256 np = cfg.numPoints[b];
            if (np == 0 || np > 255 || w > 65535) _revertInvalidProof();
            pWidths |= w << (b * 16);
            pPoints |= np << (b * 8);
            ptsTotal += np;
            claimsLen += np * (1 + w) * 20;
            alphaTotal += np * (w + RANDOM_CODEWORDS);
        }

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
        numCommitments = nCommits;
        numRounds = nRounds;
        expectedClaimsBytes = claimsLen;
        totalOpenPoints = ptsTotal;
        maxAlphaLen = alphaTotal;
        _packedWidths = pWidths;
        _packedPoints = pPoints;
        _packedGroups = pGroups;
        _packedLogArities = pArities;
        _pcsSeed = cfg.pcsSeed;
        _friSeed = cfg.friSeed;
    }

    function _publicWidth(uint256 b) internal view returns (uint256) {
        return (_packedWidths >> (b * 16)) & 0xffff;
    }

    function _batchPoints(uint256 b) internal view returns (uint256) {
        return (_packedPoints >> (b * 8)) & 0xff;
    }

    function _commitmentMatrices(uint256 c) private view returns (uint256) {
        return (_packedGroups >> (c * 8)) & 0xff;
    }

    function _roundLogArity(uint256 r) private view returns (uint256) {
        return (_packedLogArities >> (r * 4)) & 0xf;
    }

    /// @notice Verifies an opening whose commitments, claims and proof the caller has located in its own calldata.
    /// @dev Entry point for verifiers built on this contract (`UniStarkVerifier`). The caller MUST ensure that
    ///      `commitmentsOff` is the calldata offset of `numCommitments` 32-byte roots, that `openZ[i]` is the
    ///      `i`-th opening point in (matrix, point) order, that `claimValOff[i]` is the calldata offset of that
    ///      point's `publicWidth * 20` bytes of claimed values with every element `< P`, and that the opening
    ///      proof is exactly the calldata range `[proofBase, proofEnd)`.
    function _verifyOpening(
        bytes32 transcriptState,
        uint256 commitmentsOff,
        EF5[] memory openZ,
        uint256[] memory claimValOff,
        uint256 proofBase,
        uint256 proofEnd
    ) internal view {
        if (openZ.length != totalOpenPoints || claimValOff.length != totalOpenPoints) {
            _revertInvalidProof();
        }

        bytes memory pcsSeed = _pcsSeed;
        bytes memory friSeed = _friSeed;
        KeccakSponge.State memory sponge = KeccakSponge.init(
            transcriptState,
            64 + pcsSeed.length + friSeed.length + expectedClaimsBytes + totalOpenPoints * RANDOM_CODEWORDS * 20
                + finalPolyLen * 20 + numRounds * 36 + 256
        );
        KeccakSponge.observeBytes(sponge, pcsSeed);

        uint256 cursor = proofBase;
        uint256[] memory randValOff = new uint256[](totalOpenPoints);

        // 1. Absorb claimed public + hiding random-codeword evaluations in exact Plonky3 order.
        {
            uint256 ptIdx = 0;
            uint256 nb = numBatches;
            for (uint256 b = 0; b < nb;) {
                uint256 pubBytes = _publicWidth(b) * 20;
                uint256 np = _batchPoints(b);
                for (uint256 p = 0; p < np;) {
                    KeccakSponge.observeCalldata(sponge, claimValOff[ptIdx], pubBytes);

                    uint256 randBytes = RANDOM_CODEWORDS * 20;
                    if (cursor + randBytes > proofEnd) _revertInvalidProof();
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
        if (cursor + 4 > proofEnd) _revertInvalidProof();
        KeccakSponge.checkPow(sponge, batchPowBits, cursor);
        cursor += 4;
        EF5 alpha = KeccakSponge.sampleEF5(sponge);

        // 3. FRI commit phase: seed, round commitments, commit PoW, folding challenges `betas`.
        KeccakSponge.observeBytes(sponge, friSeed);
        bytes32[] memory roundRoots = new bytes32[](numRounds);
        EF5[] memory betas = new EF5[](numRounds);
        for (uint256 r = 0; r < numRounds;) {
            if (cursor + 36 > proofEnd) _revertInvalidProof();
            bytes32 root;
            assembly ("memory-safe") {
                root := calldataload(cursor)
            }
            roundRoots[r] = root;
            KeccakSponge.observeBytes32(sponge, root);
            cursor += 32;

            KeccakSponge.checkPow(sponge, commitPowBits, cursor);
            cursor += 4;
            betas[r] = KeccakSponge.sampleEF5(sponge);
            unchecked {
                ++r;
            }
        }

        // 4. Final polynomial: range-checked and absorbed here, read in Montgomery form at step 11.
        uint256 finalPolyBytes = finalPolyLen * 20;
        if (cursor + finalPolyBytes > proofEnd) _revertInvalidProof();
        KoalaBear5.checkCalldataFieldsLE(cursor, finalPolyBytes);
        KeccakSponge.observeCalldata(sponge, cursor, finalPolyBytes);
        uint256 finalPolyOff = cursor;
        cursor += finalPolyBytes;

        // 5. Query PoW + query indices.
        if (cursor + 4 > proofEnd) _revertInvalidProof();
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

        // 6. Sort the queries once (see `_sortQueries`).
        Queries memory qs = _sortQueries(indices);

        // 7. Verify input Merkle openings (Section 6) and record where each matrix's rows start and their stride.
        uint256[] memory rowBase = new uint256[](numBatches);
        uint256[] memory rowStride = new uint256[](numBatches);
        cursor = _verifyInputBatches(commitmentsOff, qs, rowBase, rowStride, cursor, proofEnd);

        // 8. Compute DEEP-ALI reduced openings per query using one batched inversion.
        _computeReducedOpenings(alpha, openZ, claimValOff, randValOff, qs, rowBase, rowStride);

        // 9. Walk FRI folding rounds, authenticate reconstructed rows via PrunedMerkle (Section 7).
        cursor = _verifyFriRounds(qs, roundRoots, betas, cursor, proofEnd);

        // 10. Exact calldata length check (rejects trailing bytes).
        if (cursor != proofEnd) _revertInvalidProof();

        // 11. Check final folded evaluation against `finalPoly(x_final)` for every query.
        _checkFinalPolynomial(qs, finalPolyOff);
    }

    /// @dev Sorts the sampled indices once. Folding maps index `i` to `i >> logArity`, which preserves
    ///      this order, so every Merkle tree (input batches and all FRI rounds) is walked in it.
    ///      Queries keep their proof position (`slot`) to locate their rows and sibling values.
    function _sortQueries(uint256[] memory indices) private view returns (Queries memory qs) {
        uint256 nq = indices.length;
        uint256 h = logLdeHeight;
        uint256[] memory keys = new uint256[](nq);
        assembly ("memory-safe") {
            for { let q := 0 } lt(q, nq) { q := add(q, 1) } {
                let o := shl(5, add(q, 1))
                mstore(add(keys, o), or(shl(32, mload(add(indices, o))), q))
            }
        }
        LibSort.insertionSort(keys);

        uint256[] memory idx = new uint256[](nq);
        uint256[] memory slot = new uint256[](nq);
        uint256[] memory rev = new uint256[](nq);
        for (uint256 j = 0; j < nq;) {
            uint256 k;
            assembly ("memory-safe") {
                k := mload(add(keys, shl(5, add(j, 1))))
            }
            uint256 i = k >> 32;
            uint256 r = KoalaBear5.reverseBits(i, h);
            assembly ("memory-safe") {
                let o := shl(5, add(j, 1))
                mstore(add(idx, o), i)
                mstore(add(slot, o), and(k, 0xffffffff))
                mstore(add(rev, o), r)
            }
            unchecked {
                ++j;
            }
        }
        qs.idx = idx;
        qs.slot = slot;
        qs.rev = rev;
        qs.val = new EF5[](nq);
        uint256 frontier;
        assembly ("memory-safe") {
            frontier := mload(0x40)
            mstore(0x40, add(frontier, shl(6, add(nq, 1))))
        }
        qs.frontier = frontier;
        qs.powTable = _buildPowTable(h);
    }

    /// @dev Builds `T[16t + w] = g^(w * 16^t)` for `t < ceil(h / 4)`, `w < 16`, where `g` generates the
    ///      order-`2^h` subgroup. `g^(16^t) = g_{h - 4t}` because Plonky3's two-adic generators satisfy
    ///      `g_{k-1} = g_k^2`, so `g^e = prod_t T[16t + nibble_t(e)]` for every `e < 2^h` (`_powG`).
    function _buildPowTable(uint256 h) internal pure returns (uint256 tbl) {
        uint256 nt = (h + 3) >> 2;
        assembly ("memory-safe") {
            tbl := mload(0x40)
            mstore(0x40, add(tbl, shl(9, nt)))
        }
        for (uint256 t = 0; t < nt;) {
            uint256 base = _twoAdicGenerator(h - 4 * t);
            assembly ("memory-safe") {
                let row := add(tbl, shl(9, t))
                let v := 1
                for { let w := 0 } lt(w, 16) { w := add(w, 1) } {
                    mstore(add(row, shl(5, w)), v)
                    v := mulmod(v, base, P)
                }
            }
            unchecked {
                ++t;
            }
        }
    }

    /// @dev `g^e` for `e < 2^logLdeHeight`, with `g` and the table from `_buildPowTable(logLdeHeight)`.
    function _powG(uint256 tbl, uint256 e) private view returns (uint256 acc) {
        uint256 nt = (logLdeHeight + 3) >> 2;
        assembly ("memory-safe") {
            acc := 1
            for { let t := 0 } lt(t, nt) { t := add(t, 1) } {
                acc := mulmod(acc, mload(add(tbl, shl(5, or(shl(4, t), and(shr(shl(2, t), e), 15))))), P)
            }
        }
    }

    /// @dev Verifies each commitment's Merkle openings. A commitment's leaf for a query is every matrix's row
    ///      followed by its own salt, in matrix order; the proof holds the `numQueries` leaves in query order,
    ///      then the sibling count and siblings. Records, per matrix, where its row inside the first leaf starts
    ///      (`rowBase`) and the leaf size (`rowStride`), so query `q`'s row is at `rowBase + q * rowStride`.
    function _verifyInputBatches(
        uint256 commitmentsOff,
        Queries memory qs,
        uint256[] memory rowBase,
        uint256[] memory rowStride,
        uint256 cursor,
        uint256 proofEnd
    ) private view returns (uint256) {
        uint256 nq = numQueries;
        uint256 nc = numCommitments;
        uint256 frontier = qs.frontier;
        uint256[] memory idx = qs.idx;
        uint256[] memory slot = qs.slot;

        uint256 b = 0; // first matrix of commitment `c`
        for (uint256 c = 0; c < nc;) {
            uint256 bEnd = b + _commitmentMatrices(c);
            uint256 leafBytes = 0;
            for (uint256 m = b; m < bEnd;) {
                rowBase[m] = cursor + leafBytes;
                leafBytes += (_publicWidth(m) + RANDOM_CODEWORDS) * 4 + SALT_BYTES;
                unchecked {
                    ++m;
                }
            }
            for (uint256 m = b; m < bEnd;) {
                rowStride[m] = leafBytes;
                unchecked {
                    ++m;
                }
            }
            uint256 leavesBytes = nq * leafBytes;
            if (cursor + leavesBytes + 2 > proofEnd) _revertInvalidProof();

            // Rows and salts are all field elements.
            KoalaBear5.checkCalldataFieldsLE(cursor, leavesBytes);

            // Leaf digests `keccak256(row_1 || salt_1 || ...)` in sorted query order, written as frontier pairs.
            assembly ("memory-safe") {
                let scratch := mload(0x40)
                for { let j := 0 } lt(j, nq) { j := add(j, 1) } {
                    let o := shl(5, add(j, 1))
                    calldatacopy(scratch, add(cursor, mul(mload(add(slot, o)), leafBytes)), leafBytes)
                    let e := add(frontier, shl(6, j))
                    mstore(e, mload(add(idx, o)))
                    mstore(add(e, 0x20), keccak256(scratch, leafBytes))
                }
            }
            cursor += leavesBytes;

            uint256 nSibs;
            bytes32 root;
            assembly ("memory-safe") {
                nSibs := shr(240, calldataload(cursor))
                root := calldataload(add(commitmentsOff, shl(5, c)))
            }
            cursor += 2;
            uint256 sibBytes = nSibs * 32;
            if (cursor + sibBytes > proofEnd) _revertInvalidProof();

            PrunedMerkle.verifyFrontier(frontier, nq, root, logLdeHeight, cursor, nSibs);
            cursor += sibBytes;
            b = bEnd;
            unchecked {
                ++c;
            }
        }
        return cursor;
    }

    /// @dev Computes every query's DEEP-ALI reduced opening
    ///      `sum_p (sum_i alpha^(off_p + i) * (p_i(z_p) - p_i(x_q))) / (z_p - x_q)` in Montgomery form
    ///      (`R * value`): claimed values and rows are used as raw Montgomery words, so no per-element
    ///      conversion is needed and FRI leaves can be rebuilt from `qs.val` byte for byte.
    ///      With `a_p = alpha^(off_p)`, `S_p = a_p * sum_i alpha^i p_i(z_p)`, `B_b(x) = sum_i alpha^i row_b(x)[i]`
    ///      and `1 / (z - x) = -Q_z(x) / D_z(x)` (`KoalaBear5.linearInverseCoeffs`; `D_z` has base-field
    ///      coefficients), point `p` of batch `b` contributes `(S_p - a_p B_b(x)) / (z_p - x)`. The (batch, point)
    ///      pairs are grouped by distinct point `z` (exact equality of the packed canonical EF5 word), and the
    ///      terms sharing `z` share the denominator, so with `S_z = sum_(z_p = z) S_p` and
    ///      `A_(b,z) = sum_(p in b, z_p = z) a_p` the reduced opening is the same field element
    ///      `ro(x) = sum_z (U_z(x) + sum_b B_b(x) V_(b,z)(x)) / D_z(x)`, `U_z = -S_z Q_z`, `V_(b,z) = A_(b,z) Q_z`.
    ///      `Q_z`, `D_z` and `U_z` are computed once per distinct point and `V_(b,z)` once per (batch, distinct
    ///      point); per query this costs one base-field `D_z(x)` per distinct point (all inverted in one batch),
    ///      lazy wide sums of `U_z` and `V_(b,z)` at `x` scaled by `1 / D_z(x)`, and one extension
    ///      multiplication per batch. A uni-STARK opening has two distinct points (`zeta`, `zeta * g`).
    function _computeReducedOpenings(
        EF5 alpha,
        EF5[] memory openZ,
        uint256[] memory claimValOff,
        uint256[] memory randValOff,
        Queries memory qs,
        uint256[] memory rowBase,
        uint256[] memory rowStride
    ) internal view {
        uint256 nq = numQueries;
        uint256 nb = numBatches;

        uint256 maxW = 0;
        for (uint256 b = 0; b < nb;) {
            uint256 w = _publicWidth(b) + RANDOM_CODEWORDS;
            if (w > maxW) maxW = w;
            unchecked {
                ++b;
            }
        }

        // `storeMat(alpha)`, the wide layout of alpha^0 .. alpha^(maxW - 1) for row dot products, and alpha^maxW.
        uint256 matAlpha;
        uint256 wide;
        assembly ("memory-safe") {
            matAlpha := mload(0x40)
            wide := add(matAlpha, 0x140)
            mstore(0x40, add(wide, shl(6, maxW)))
        }
        KoalaBear5.storeMat(matAlpha, alpha);
        EF5 alphaMaxW = KoalaBear5.storePowersWide(matAlpha, wide, maxW);

        (
            uint256 nZ,
            uint256[] memory entZ,
            uint256[] memory entEnd,
            uint256[] memory dCoef,
            uint256 uCoef,
            uint256 vCoef
        ) = _groupOpenings(openZ, claimValOff, randValOff, matAlpha, wide, maxW, alphaMaxW);

        // `x_q` and every `1 / D_z(x_q)` (one batched base-field inversion).
        uint256[] memory xs = new uint256[](nq);
        uint256[] memory dInv = new uint256[](nq * nZ);
        {
            uint256 tbl = qs.powTable;
            uint256[] memory rev = qs.rev;
            bool zero = false;
            for (uint256 j = 0; j < nq;) {
                uint256 x = mulmod(KoalaBear5.GENERATOR, _powG(tbl, rev[j]), P);
                xs[j] = x;
                assembly ("memory-safe") {
                    let out := add(dInv, shl(5, add(mul(j, nZ), 1)))
                    let dc := add(dCoef, 0x20)
                    for { let z := 0 } lt(z, nZ) { z := add(z, 1) } {
                        let d := mload(add(dc, shl(5, z)))
                        // D(x) = x^5 + d4 x^4 + ... + d0 by Horner; partial sums `< 2P` feed MULMOD directly.
                        let v := add(x, shr(192, d))
                        v := add(mulmod(v, x, P), and(shr(144, d), M48))
                        v := add(mulmod(v, x, P), and(shr(96, d), M48))
                        v := add(mulmod(v, x, P), and(shr(48, d), M48))
                        v := addmod(mulmod(v, x, P), and(d, M48), P)
                        zero := or(zero, iszero(v))
                        mstore(add(out, shl(5, z)), v)
                    }
                }
                unchecked {
                    ++j;
                }
            }
            // `D_z(x) = 0` iff `x == z`; every opening point is some distinct `z`.
            if (zero) _revertInvalidProof();
            KoalaBear5.batchInvBase(dInv);
        }

        // Per query: `t_(z,k) = x^k / D_z(x)` (k = 0..4) into `tz + 160 z`, then
        // ro = sum_b B_b(x) * sum_(z in b) V_(b,z)(x) / D_z(x) + sum_z U_z(x) / D_z(x).
        // Every `t` is `< P` and every stored wide coefficient lane is canonical, so each product is `< 2^62`.
        // A `U` lane sums `5 * nZ <= 5 * totalOpenPoints <= 5 * 16 * 255 < 2^15` products, a `V` lane
        // `5 * (distinct points of one batch) <= 5 * 255 < 2^11`, so all lanes stay `< 2^77 < 2^85`: no carries.
        uint256 tz;
        assembly ("memory-safe") {
            tz := mload(0x40)
            mstore(0x40, add(tz, mul(nZ, 160)))
        }
        uint256[] memory slot = qs.slot;
        EF5[] memory val = qs.val;
        for (uint256 j = 0; j < nq;) {
            uint256 x = xs[j];
            uint256 rowOff = slot[j];
            uint256 ua = 0;
            uint256 ub = 0;
            assembly ("memory-safe") {
                let ip := add(dInv, shl(5, add(mul(j, nZ), 1)))
                for { let z := 0 } lt(z, nZ) { z := add(z, 1) } {
                    let t := mload(add(ip, shl(5, z)))
                    let c := add(uCoef, mul(z, 320))
                    let tp := add(tz, mul(z, 160))
                    mstore(tp, t)
                    ua := add(ua, mul(t, mload(c)))
                    ub := add(ub, mul(t, mload(add(c, 0x20))))
                    t := mulmod(t, x, P)
                    mstore(add(tp, 0x20), t)
                    ua := add(ua, mul(t, mload(add(c, 0x40))))
                    ub := add(ub, mul(t, mload(add(c, 0x60))))
                    t := mulmod(t, x, P)
                    mstore(add(tp, 0x40), t)
                    ua := add(ua, mul(t, mload(add(c, 0x80))))
                    ub := add(ub, mul(t, mload(add(c, 0xa0))))
                    t := mulmod(t, x, P)
                    mstore(add(tp, 0x60), t)
                    ua := add(ua, mul(t, mload(add(c, 0xc0))))
                    ub := add(ub, mul(t, mload(add(c, 0xe0))))
                    t := mulmod(t, x, P)
                    mstore(add(tp, 0x80), t)
                    ua := add(ua, mul(t, mload(add(c, 0x100))))
                    ub := add(ub, mul(t, mload(add(c, 0x120))))
                }
            }
            EF5 ro = KoalaBear5.fromWide(ua, ub);
            uint256 e = 0;
            for (uint256 b = 0; b < nb;) {
                uint256 eEnd = entEnd[b];
                uint256 va = 0;
                uint256 vb = 0;
                assembly ("memory-safe") {
                    let ez := add(entZ, 0x20)
                    for {} lt(e, eEnd) { e := add(e, 1) } {
                        let tp := add(tz, mul(mload(add(ez, shl(5, e))), 160))
                        let c := add(vCoef, mul(e, 320))
                        let t := mload(tp)
                        va := add(va, mul(t, mload(c)))
                        vb := add(vb, mul(t, mload(add(c, 0x20))))
                        t := mload(add(tp, 0x20))
                        va := add(va, mul(t, mload(add(c, 0x40))))
                        vb := add(vb, mul(t, mload(add(c, 0x60))))
                        t := mload(add(tp, 0x40))
                        va := add(va, mul(t, mload(add(c, 0x80))))
                        vb := add(vb, mul(t, mload(add(c, 0xa0))))
                        t := mload(add(tp, 0x60))
                        va := add(va, mul(t, mload(add(c, 0xc0))))
                        vb := add(vb, mul(t, mload(add(c, 0xe0))))
                        t := mload(add(tp, 0x80))
                        va := add(va, mul(t, mload(add(c, 0x100))))
                        vb := add(vb, mul(t, mload(add(c, 0x120))))
                    }
                }
                EF5 rowDot = KoalaBear5.dotWideCalldataLE(
                    wide, rowBase[b] + rowOff * rowStride[b], _publicWidth(b) + RANDOM_CODEWORDS
                );
                ro = ro.add(rowDot.mul(KoalaBear5.fromWide(va, vb)));
                unchecked {
                    ++b;
                }
            }
            val[j] = ro;
            unchecked {
                ++j;
            }
        }
    }

    /// @dev Groups the (batch, point) openings by distinct point. Returns the `nZ` distinct points' packed `D_z`
    ///      coefficients (`dCoef`) and wide `U_z` coefficients (k = 0..4, at `uCoef + 320 z`), and per batch `b`
    ///      the entries `[entEnd[b - 1], entEnd[b])`, one per distinct point the batch opens at: its point index
    ///      `entZ[e]` and wide `V_(b,z)` coefficients (at `vCoef + 320 e`). See `_computeReducedOpenings`.
    function _groupOpenings(
        EF5[] memory openZ,
        uint256[] memory claimValOff,
        uint256[] memory randValOff,
        uint256 matAlpha,
        uint256 wide,
        uint256 maxW,
        EF5 alphaMaxW
    )
        private
        view
        returns (
            uint256 nZ,
            uint256[] memory entZ,
            uint256[] memory entEnd,
            uint256[] memory dCoef,
            uint256 uCoef,
            uint256 vCoef
        )
    {
        uint256 nb = numBatches;
        entEnd = new uint256[](nb);
        uint256 nE = 0;
        {
            uint256 nPts = totalOpenPoints;
            EF5[] memory zs = new EF5[](nPts);
            entZ = new uint256[](nPts);
            EF5[] memory sumS = new EF5[](nPts);
            EF5[] memory entA = new EF5[](nPts);
            uint256 ptIdx = 0;
            EF5 a = KoalaBear5.ONE;
            for (uint256 b = 0; b < nb;) {
                uint256 pubW = _publicWidth(b);
                uint256 np = _batchPoints(b);
                uint256 eStart = nE;
                for (uint256 p = 0; p < np;) {
                    // sum_i alpha^i p_i(z_p) over the public then the random-codeword values (Horner).
                    EF5 s =
                        KoalaBear5.hornerMatCalldataLE(matAlpha, randValOff[ptIdx], RANDOM_CODEWORDS, KoalaBear5.ZERO);
                    s = KoalaBear5.hornerMatCalldataLE(matAlpha, claimValOff[ptIdx], pubW, s);
                    // Group by the full packed EF5 word; callers pass canonical points, so equal words are
                    // exactly equal points (a non-canonical duplicate would only stay ungrouped).
                    uint256 zw = EF5.unwrap(openZ[ptIdx]);
                    uint256 zi = 0;
                    while (zi < nZ && EF5.unwrap(zs[zi]) != zw) {
                        ++zi;
                    }
                    if (zi == nZ) {
                        zs[zi] = EF5.wrap(zw);
                        ++nZ;
                    }
                    sumS[zi] = sumS[zi].add(a.mul(s));
                    uint256 e = eStart;
                    while (e < nE && entZ[e] != zi) {
                        ++e;
                    }
                    if (e == nE) {
                        entZ[e] = zi;
                        ++nE;
                    }
                    entA[e] = entA[e].add(a);
                    a = a.mul(_wideAlphaPow(wide, pubW + RANDOM_CODEWORDS, maxW, alphaMaxW));
                    unchecked {
                        ++ptIdx;
                        ++p;
                    }
                }
                entEnd[b] = nE;
                unchecked {
                    ++b;
                }
            }
            (dCoef, uCoef, vCoef) = _storeDeepCoeffs(zs, sumS, entZ, entA, nZ, nE);
        }
    }

    /// @dev `alpha^k` for `k <= maxW`, from the wide table (`k < maxW`) or `alpha^maxW`.
    function _wideAlphaPow(uint256 wide, uint256 k, uint256 maxW, EF5 alphaMaxW) private pure returns (EF5) {
        if (k == maxW) return alphaMaxW;
        uint256 w0;
        uint256 w1;
        assembly ("memory-safe") {
            w0 := mload(add(wide, shl(6, k)))
            w1 := mload(add(add(wide, shl(6, k)), 0x20))
        }
        return KoalaBear5.fromWide(w0, w1);
    }

    /// @dev Per distinct point `zs[z]` (`z < nZ`): one `linearInverseCoeffs`, the packed `D_z` and the wide
    ///      `U_z = -S_z Q_z`; per entry `e < nE` (at point `entZ[e]`): the wide `V_e = A_e Q_(entZ[e])`
    ///      (see `_computeReducedOpenings`).
    function _storeDeepCoeffs(
        EF5[] memory zs,
        EF5[] memory sumS,
        uint256[] memory entZ,
        EF5[] memory entA,
        uint256 nZ,
        uint256 nE
    ) private pure returns (uint256[] memory dCoef, uint256 uCoef, uint256 vCoef) {
        dCoef = new uint256[](nZ);
        assembly ("memory-safe") {
            uCoef := mload(0x40)
            vCoef := add(uCoef, mul(nZ, 320))
            mstore(0x40, add(vCoef, mul(nE, 320)))
        }
        for (uint256 z = 0; z < nZ;) {
            (EF5 q0, EF5 q1, EF5 q2, EF5 q3, uint256 d) = KoalaBear5.linearInverseCoeffs(zs[z]);
            dCoef[z] = d;
            _storeScaledQ(uCoef + 320 * z, sumS[z].neg(), q0, q1, q2, q3);
            for (uint256 e = 0; e < nE;) {
                if (entZ[e] == z) _storeScaledQ(vCoef + 320 * e, entA[e], q0, q1, q2, q3);
                unchecked {
                    ++e;
                }
            }
            unchecked {
                ++z;
            }
        }
    }

    /// @dev Stores the wide coefficients (k = 0..4) of `c * Q`, `Q = x^4 + q3 x^3 + q2 x^2 + q1 x + q0`, at `ptr`.
    function _storeScaledQ(uint256 ptr, EF5 c, EF5 q0, EF5 q1, EF5 q2, EF5 q3) private pure {
        KoalaBear5.storeWide(ptr, c.mul(q0));
        KoalaBear5.storeWide(ptr + 0x40, c.mul(q1));
        KoalaBear5.storeWide(ptr + 0x80, c.mul(q2));
        KoalaBear5.storeWide(ptr + 0xc0, c.mul(q3));
        KoalaBear5.storeWide(ptr + 0x100, c);
    }

    function _verifyFriRounds(
        Queries memory qs,
        bytes32[] memory roundRoots,
        EF5[] memory betas,
        uint256 cursor,
        uint256 proofEnd
    ) private view returns (uint256) {
        uint256 nq = numQueries;
        uint256 nr = numRounds;
        uint256 frontier = qs.frontier;
        uint256[] memory idx = qs.idx;
        uint256[] memory slot = qs.slot;
        uint256[] memory rev = qs.rev;
        EF5[] memory val = qs.val;
        // Row buffer (`8 * 20 + 32` bytes), `storeMat(beta^i)` for `1 <= i < 8`, and 8 butterfly outputs.
        uint256 scratch;
        uint256 mats;
        uint256 cb;
        assembly ("memory-safe") {
            scratch := mload(0x40)
            mats := add(scratch, 0x100)
            cb := add(mats, 0x8c0)
            mstore(0x40, add(cb, 0x100))
        }

        // Fold factor `s = g_n^(-(rev mod 2^m))` of each query for round 0 (`n` = current, `m` = folded log height).
        uint256 logCurHeight = logLdeHeight;
        uint256[] memory sFold = new uint256[](nq);
        if (nr > 0) {
            uint256 mask = (1 << (logCurHeight - _roundLogArity(0))) - 1;
            uint256 full = (1 << logCurHeight) - 1;
            uint256 tbl = qs.powTable;
            for (uint256 j = 0; j < nq;) {
                sFold[j] = _powG(tbl, ((1 << logCurHeight) - (rev[j] & mask)) & full);
                unchecked {
                    ++j;
                }
            }
        }

        for (uint256 r = 0; r < nr;) {
            uint256 logArity = _roundLogArity(r);
            uint256 arity = 1 << logArity;
            uint256 logFoldedHeight = logCurHeight - logArity;
            uint256 entryBytes = (arity - 1) * 20 + SALT_BYTES;
            uint256 allEntriesBytes = nq * entryBytes;
            if (cursor + allEntriesBytes + 2 > proofEnd) _revertInvalidProof();

            KoalaBear5.checkCalldataFieldsLE(cursor, allEntriesBytes);

            FriFold.storeMats(mats, betas[r], arity);
            uint256 nextLogArity = r + 1 < nr ? _roundLogArity(r + 1) : 0;
            for (uint256 j = 0; j < nq;) {
                uint256 i = idx[j];
                uint256 groupIdx = i >> logArity;
                uint256 entryOff = cursor + slot[j] * entryBytes;
                bytes32 leaf = _assembleFriLeaf(scratch, entryOff, i & (arity - 1), entryBytes, val[j]);
                assembly ("memory-safe") {
                    let e := add(frontier, shl(6, j))
                    mstore(e, groupIdx)
                    mstore(add(e, 0x20), leaf)
                }
                uint256 s = sFold[j];
                val[j] = FriFold.foldRow(scratch, logArity, mats, s, cb);
                idx[j] = groupIdx;
                if (nextLogArity != 0) {
                    sFold[j] = _nextFoldFactor(s, logArity, nextLogArity, rev[j], logFoldedHeight);
                }
                unchecked {
                    ++j;
                }
            }
            cursor += allEntriesBytes;

            uint256 nSibs;
            assembly ("memory-safe") {
                nSibs := shr(240, calldataload(cursor))
            }
            cursor += 2;
            uint256 sibBytes = nSibs * 32;
            if (cursor + sibBytes > proofEnd) _revertInvalidProof();

            PrunedMerkle.verifyFrontier(frontier, nq, roundRoots[r], logFoldedHeight, cursor, nSibs);
            cursor += sibBytes;
            logCurHeight = logFoldedHeight;
            unchecked {
                ++r;
            }
        }
        return cursor;
    }

    /// @dev Writes the opened FRI row `siblings[0..pos) || folded || siblings[pos..) || salt` (20 bytes per
    ///      EF5, little-endian Montgomery) at `scratch` and returns its leaf digest. `entryBytes` covers the
    ///      `arity - 1` sibling values plus the salt.
    function _assembleFriLeaf(uint256 scratch, uint256 entryOff, uint256 pos, uint256 entryBytes, EF5 folded)
        private
        pure
        returns (bytes32 leaf)
    {
        uint256 before = pos * 20;
        KoalaBear5.writeMemMontLE(scratch + before, folded);
        assembly ("memory-safe") {
            calldatacopy(scratch, entryOff, before)
            // Overwrites the 12 zero bytes `writeMemMontLE` stored past the folded value.
            calldatacopy(add(add(scratch, before), 20), add(entryOff, before), sub(entryBytes, before))
            leaf := keccak256(scratch, add(entryBytes, 20))
        }
    }

    /// @dev Next round's fold factor. With `e_r = rev mod 2^(m_r)` and `s_r = g_(n_r)^(-e_r)`, where round `r`
    ///      folds height `n_r` to `m_r = n_r - k_r` and `n_(r+1) = m_r`:
    ///      `s_r^(2^k_r) = g_(m_r)^(-e_r) = s_(r+1) * g_(k_(r+1))^(-h)` with `h = (rev >> m_(r+1)) mod 2^k_(r+1)`,
    ///      so `s_(r+1) = s_r^(2^k_r) * g_(k_(r+1))^h`, and `g_k^h = g_3^(h * 2^(3 - k))` is an 8th root of unity.
    function _nextFoldFactor(uint256 s, uint256 logArity, uint256 nextLogArity, uint256 rev, uint256 logFoldedHeight)
        private
        pure
        returns (uint256 r)
    {
        assembly ("memory-safe") {
            r := s
            for { let i := 0 } lt(i, logArity) { i := add(i, 1) } { r := mulmod(r, r, P) }
            let h := and(shr(sub(logFoldedHeight, nextLogArity), rev), sub(shl(nextLogArity, 1), 1))
            let root := and(shr(shl(5, shl(sub(3, nextLogArity), h)), OMEGA8_POWERS), 0xffffffff)
            r := mulmod(r, root, P)
        }
    }

    /// @dev `finalPoly(x_final) == folded` for every query, both sides in Montgomery form. The final domain
    ///      has log height `h_f = logBlowup + logFinalPolyLen`, and `x_final = g_(h_f)^(rev mod 2^(h_f))`
    ///      `= g^((rev mod 2^(h_f)) << (logLdeHeight - h_f))` with `g` of order `2^logLdeHeight`.
    function _checkFinalPolynomial(Queries memory qs, uint256 polyOff) private view {
        uint256 n = finalPolyLen;
        uint256 wide;
        assembly ("memory-safe") {
            wide := mload(0x40)
            mstore(0x40, add(wide, shl(6, n)))
        }
        KoalaBear5.storeWideCalldataLE(wide, polyOff, n);

        uint256 logFinalHeight = logBlowup + logFinalPolyLen;
        uint256 mask = (1 << logFinalHeight) - 1;
        uint256 shift = logLdeHeight - logFinalHeight;
        uint256 tbl = qs.powTable;
        uint256[] memory rev = qs.rev;
        EF5[] memory val = qs.val;
        uint256 nq = numQueries;
        for (uint256 j = 0; j < nq;) {
            uint256 xFinal = _powG(tbl, (rev[j] & mask) << shift);
            if (EF5.unwrap(KoalaBear5.evalWideAtBase(wide, n, xFinal)) != EF5.unwrap(val[j])) _revertInvalidProof();
            unchecked {
                ++j;
            }
        }
    }

    /// @dev Precomputed KoalaBear two-adic generators (order 2^k, k = 0..24), matching Plonky3.
    function _twoAdicGenerator(uint256 k) internal pure returns (uint256) {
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
        _revertInvalidProof();
    }

    /// @dev Reverts with `InvalidProof()` (selector `0x09bde339`), shared by `IPcsVerifier` and `IStarkVerifier`.
    function _revertInvalidProof() internal pure {
        assembly ("memory-safe") {
            mstore(0x00, 0x09bde339)
            revert(0x1c, 0x04)
        }
    }
}
// forge-lint: disable-end(require-revert-in-loop)
