// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(require-revert-in-loop)
// Bounded public-input loops intentionally revert on non-canonical elements.
import {IStarkVerifier} from "../interfaces/IStarkVerifier.sol";
import {HidingFriVerifier} from "../pcs/HidingFriVerifier.sol";
import {EF5, KoalaBear5} from "../fields/KoalaBear5.sol";
import {KeccakSponge} from "../crypto/KeccakSponge.sol";

/// @title UniStarkVerifier
/// @notice Verifier for Plonky3 `p3-uni-stark` proofs in zero-knowledge mode over `HidingFriPcs`
///         (KoalaBear^5 = F_p[X] / (X^5 + X^2 - 1), Keccak-256 Merkle trees and Fiat-Shamir).
/// @dev A deployable verifier is generated per AIR and configuration by `monad-pq-stark` (`prover/`),
///      which supplies the AIR's constraint fold (`_evalConstraints`) and transcript seed (`_starkSeed`).
///      This contract reproduces `p3_uni_stark::verify` at the pinned Plonky3 revision:
///      transcript (`StarkShape` seed, trace root, public values, `alpha`, quotient root, random
///      root, out-of-domain PoW, `zeta`), Lagrange selectors and vanishing polynomial at `zeta`,
///      quotient recomposition from its chunks, the folded-constraint identity
///      `C(zeta) = Q(zeta) * Z_H(zeta)`, and the `HidingFriPcs` opening of every claimed value.
///      Opening verification stays in `HidingFriVerifier`, reached through its internal entry point.
///      Supported shapes: no preprocessed columns, base-field constraints only, at most 8 quotient
///      chunks (constraint degree <= 4).
///
///      Proof layout (no ABI padding; field elements are 4-byte little-endian Montgomery, `< P`):
///      `[0, 96)`   random, trace and quotient Merkle roots (the PCS commitment order),
///      `[96, 100)` out-of-domain PoW witness (zero when `oodPowBits == 0`),
///      then the opened values as KoalaBear^5 elements (20 bytes each): random polynomial at `zeta`
///      (5), trace at `zeta` (W), trace at `zeta * g` (W, when the AIR reads the next row), and each
///      quotient chunk's 5 base coordinates at `zeta`; then the `HidingFriVerifier` opening proof.
abstract contract UniStarkVerifier is HidingFriVerifier, IStarkVerifier {
    using KoalaBear5 for EF5;

    error InvalidStarkConfig();
    /// @notice `verifyOpening` is not exposed by STARK verifiers; openings are verified inside `verify`.
    error UnsupportedEntryPoint();

    uint256 private constant P = KoalaBear5.P;
    uint256 private constant EF_BYTES = 20; // one KoalaBear^5 element on the wire
    uint256 private constant EXT_DEGREE = 5;
    uint256 private constant HEADER_BYTES = 100; // three roots + out-of-domain PoW witness
    uint256 private constant MAX_LOG_QUOTIENT_CHUNKS = 3; // 2 + 8 matrices within HidingFriVerifier's 16

    /// @dev Domain separator of `configHash`, versioned with the proof format.
    bytes32 private constant CONFIG_DOMAIN =
        keccak256("monad-pq-verifier/UniStarkVerifier/v1 p3-uni-stark ZK HidingFriPcs KoalaBear5 Keccak-256");

    struct StarkParams {
        uint256 logTraceHeight; // log2 N, trace rows before the zero-knowledge doubling
        uint256 traceWidth;
        uint256 numPublicValues;
        uint256 logNumQuotientChunks; // log2 of the chunk count, including the zero-knowledge doubling
        bool opensNextRow; // the AIR declares next-row columns (Plonky3 `main_next_row_columns`)
        uint256 oodPowBits;
        bytes32 airDigest; // digest of the generated constraint system
    }

    struct FriParams {
        uint256 logBlowup;
        uint256 logFinalPolyLen;
        uint256 numQueries;
        uint256 batchPowBits;
        uint256 commitPowBits;
        uint256 queryPowBits;
        uint256[] logArities;
        bytes pcsSeed;
        bytes friSeed;
    }

    /// @notice Values the generated constraint fold reads.
    struct ConstraintInputs {
        uint256 mainLocal; // calldata offset of the trace row at zeta (traceWidth elements)
        uint256 mainNext; // calldata offset of the trace row at zeta * g (0 when not opened)
        uint256[] publicValues; // canonical, `< P`
        EF5 alpha;
        EF5 isFirstRow;
        EF5 isLastRow;
        EF5 isTransition;
        EF5[] zetaPow2; // zeta^(2^i) for i = 0..logTraceHeight
    }

    uint256 public immutable traceWidth;
    uint256 public immutable numPublicValues;
    uint256 public immutable numQuotientChunks;
    bool public immutable opensNextRow;
    uint256 public immutable oodPowBits;
    bytes32 public immutable airDigest;
    bytes32 private immutable _configHash;

    uint256 private immutable _openedBytes; // opened values section
    uint256 private immutable _gN; // generator of the size-N trace subgroup
    uint256 private immutable _gNInv;
    uint256 private immutable _shiftPowNInv; // 3^-N: chunk domains are cosets of shift 3 * g_Q^i
    uint256 private immutable _omegaKInv; // inverse of the order-k root of unity g_Q^N
    uint256 private immutable _negKInv; // (-k)^-1: every chunk's leave-one-out denominator is -k

    constructor(StarkParams memory sp, FriParams memory fp) HidingFriVerifier(_pcsConfig(sp, fp)) {
        uint256 logN = sp.logTraceHeight;
        uint256 k = 1 << sp.logNumQuotientChunks;
        uint256 maxPoints = sp.opensNextRow ? 2 : 1;
        // `logN + 1 + logBlowup <= 24` is enforced by HidingFriVerifier.
        if (
            logN == 0 || sp.traceWidth == 0 || sp.traceWidth > 4096 || sp.numPublicValues > 4096
                || logN + sp.logNumQuotientChunks > 24 || sp.oodPowBits > 30 || _starkSeed().length < 32
        ) revert InvalidStarkConfig();
        // Plonky3's hiding budget: every opened matrix has N mask rows, which must cover
        // 2 * (EXT_DEGREE * openingPoints + numQueries) disclosed evaluations.
        if ((1 << logN) < 2 * (EXT_DEGREE * maxPoints + fp.numQueries)) revert InvalidStarkConfig();

        traceWidth = sp.traceWidth;
        numPublicValues = sp.numPublicValues;
        numQuotientChunks = k;
        opensNextRow = sp.opensNextRow;
        oodPowBits = sp.oodPowBits;
        airDigest = sp.airDigest;
        _openedBytes = (EXT_DEGREE + sp.traceWidth * maxPoints + EXT_DEGREE * k) * EF_BYTES;

        uint256 gN = _twoAdicGenerator(logN);
        _gN = gN;
        _gNInv = KoalaBear5.invBase(gN);
        _shiftPowNInv = KoalaBear5.invBase(KoalaBear5.powBase(KoalaBear5.GENERATOR, 1 << logN));
        _omegaKInv = KoalaBear5.invBase(_twoAdicGenerator(sp.logNumQuotientChunks));
        _negKInv = KoalaBear5.invBase(P - k);

        _configHash = keccak256(
            abi.encode(
                CONFIG_DOMAIN,
                sp.airDigest,
                logN,
                sp.traceWidth,
                sp.numPublicValues,
                sp.logNumQuotientChunks,
                sp.opensNextRow,
                sp.oodPowBits,
                keccak256(_starkSeed()),
                fp.logBlowup,
                fp.logFinalPolyLen,
                fp.numQueries,
                fp.batchPowBits,
                fp.commitPowBits,
                fp.queryPowBits,
                fp.logArities,
                keccak256(fp.pcsSeed),
                keccak256(fp.friSeed)
            )
        );
    }

    /// @dev PCS layout of a ZK uni-STARK: commitments (random, trace, quotient); the random
    ///      polynomial and each quotient chunk are 5 base columns opened at zeta, the trace is
    ///      opened at zeta (and zeta * g). All matrices live on the doubled trace domain.
    function _pcsConfig(StarkParams memory sp, FriParams memory fp) private pure returns (Config memory cfg) {
        if (sp.logNumQuotientChunks == 0 || sp.logNumQuotientChunks > MAX_LOG_QUOTIENT_CHUNKS) {
            revert InvalidStarkConfig();
        }
        uint256 k = 1 << sp.logNumQuotientChunks;
        cfg.publicWidths = new uint256[](2 + k);
        cfg.numPoints = new uint256[](2 + k);
        cfg.publicWidths[0] = EXT_DEGREE;
        cfg.numPoints[0] = 1;
        cfg.publicWidths[1] = sp.traceWidth;
        cfg.numPoints[1] = sp.opensNextRow ? 2 : 1;
        for (uint256 i = 0; i < k; ++i) {
            cfg.publicWidths[2 + i] = EXT_DEGREE;
            cfg.numPoints[2 + i] = 1;
        }
        cfg.matricesPerCommitment = new uint256[](3);
        cfg.matricesPerCommitment[0] = 1;
        cfg.matricesPerCommitment[1] = 1;
        cfg.matricesPerCommitment[2] = k;
        cfg.logTraceHeight = sp.logTraceHeight;
        cfg.logBlowup = fp.logBlowup;
        cfg.logFinalPolyLen = fp.logFinalPolyLen;
        cfg.numQueries = fp.numQueries;
        cfg.batchPowBits = fp.batchPowBits;
        cfg.commitPowBits = fp.commitPowBits;
        cfg.queryPowBits = fp.queryPowBits;
        cfg.logArities = fp.logArities;
        cfg.pcsSeed = fp.pcsSeed;
        cfg.friSeed = fp.friSeed;
    }

    /// @notice Always reverts: a STARK verifier checks its PCS opening only as part of `verify`.
    /// @dev `_verifyOpening` must have a single caller. With two, solc's `via_ir` pipeline compiles it as a
    ///      separate function, and the FRI round loop no longer fits in the EVM stack.
    function verifyOpening(bytes32, bytes32[] calldata, bytes calldata, bytes calldata) external pure override {
        revert UnsupportedEntryPoint();
    }

    /// @inheritdoc IStarkVerifier
    function configHash() external view override returns (bytes32) {
        return _configHash;
    }

    /// @inheritdoc IStarkVerifier
    function verify(uint32[] calldata publicInputs, bytes calldata proof) external view override {
        uint256 npv = numPublicValues;
        uint256 openedOff = HEADER_BYTES;
        uint256 pcsOff = HEADER_BYTES + _openedBytes;
        if (publicInputs.length != npv || proof.length < pcsOff) revert InvalidProof();
        uint256 base;
        assembly ("memory-safe") {
            base := proof.offset
        }
        KoalaBear5.checkCalldataFieldsLE(base + openedOff, _openedBytes);

        // Public values: canonical for the constraints, Montgomery little-endian for the transcript.
        uint256[] memory pv = new uint256[](npv);
        bytes memory pvWire = new bytes(npv * 4 + 32);
        assembly ("memory-safe") {
            mstore(pvWire, mul(npv, 4))
        }
        for (uint256 i = 0; i < npv; ++i) {
            uint256 x = publicInputs[i];
            if (x >= P) revert InvalidProof();
            pv[i] = x;
            uint256 m = mulmod(x, KoalaBear5.R, P);
            assembly ("memory-safe") {
                m := or(shl(8, and(m, 0x00ff00ff)), and(shr(8, m), 0x00ff00ff))
                m := or(shl(16, and(m, 0x0000ffff)), shr(16, m))
                let dst := add(add(pvWire, 32), mul(i, 4))
                mstore(dst, or(shl(224, m), and(mload(dst), shr(32, not(0)))))
            }
        }

        (EF5 alpha, EF5 zeta, bytes32 pcsState) = _replayTranscript(base, pvWire);

        _checkConstraints(base, pv, alpha, zeta);
        _verifyClaims(pcsState, zeta, proof);
    }

    /// @dev Hands the opened values to `HidingFriVerifier` as claims, in PCS order:
    ///      random(zeta), trace(zeta), [trace(zeta * g)], chunk_i(zeta).
    function _verifyClaims(bytes32 pcsState, EF5 zeta, bytes calldata proof) private view {
        uint256 k = numQuotientChunks;
        uint256 rowBytes = traceWidth * EF_BYTES;
        uint256 pt = opensNextRow ? 3 : 2;
        EF5[] memory openZ = new EF5[](pt + k);
        uint256[] memory claimValOff = new uint256[](pt + k);
        uint256 base;
        assembly ("memory-safe") {
            base := proof.offset
        }
        uint256 off = base + HEADER_BYTES;
        openZ[0] = zeta;
        claimValOff[0] = off;
        off += EXT_DEGREE * EF_BYTES;
        openZ[1] = zeta;
        claimValOff[1] = off;
        off += rowBytes;
        if (pt == 3) {
            openZ[2] = zeta.mulBase(_gN);
            claimValOff[2] = off;
            off += rowBytes;
        }
        for (uint256 i = 0; i < k; ++i) {
            openZ[pt + i] = zeta;
            claimValOff[pt + i] = off;
            off += EXT_DEGREE * EF_BYTES;
        }

        // The three roots open the proof; `verify` checked that the opening proof `[off, end)` is in bounds.
        _verifyOpening(pcsState, base, openZ, claimValOff, off, base + proof.length);
    }

    /// @dev Replays the `p3-uni-stark` transcript up to `zeta` and returns the sponge chaining state
    ///      the opening argument continues from.
    function _replayTranscript(uint256 base, bytes memory pvWire)
        private
        view
        returns (EF5 alpha, EF5 zeta, bytes32 pcsState)
    {
        bytes memory seed = _starkSeed();
        // The sponge starts empty and absorbs the seed: its first word is the initial buffer,
        // the rest is absorbed through a view of `seed` shifted by one word.
        bytes32 head;
        bytes memory tail;
        assembly ("memory-safe") {
            head := mload(add(seed, 32))
            tail := add(seed, 32)
            mstore(tail, sub(mload(seed), 32))
        }
        KeccakSponge.State memory sponge = KeccakSponge.init(head, seed.length + pvWire.length + 3 * 32 + 128);
        KeccakSponge.observeBytes(sponge, tail);

        bytes32 randomRoot;
        bytes32 traceRoot;
        bytes32 quotientRoot;
        assembly ("memory-safe") {
            randomRoot := calldataload(base)
            traceRoot := calldataload(add(base, 32))
            quotientRoot := calldataload(add(base, 64))
        }
        KeccakSponge.observeBytes32(sponge, traceRoot);
        KeccakSponge.observeBytes(sponge, pvWire);
        alpha = KeccakSponge.sampleEF5(sponge);

        KeccakSponge.observeBytes32(sponge, quotientRoot);
        KeccakSponge.observeBytes32(sponge, randomRoot);
        KeccakSponge.checkPow(sponge, oodPowBits, base + 96);
        zeta = KeccakSponge.sampleEF5(sponge);
        // Right after a sample the input buffer holds exactly the last digest.
        pcsState = sponge.outWord;
    }

    /// @dev Selectors, quotient recomposition and the folded-constraint identity at `zeta`.
    function _checkConstraints(uint256 base, uint256[] memory pv, EF5 alpha, EF5 zeta) private view {
        uint256 logN = logTraceHeight;
        EF5[] memory zetaPow2 = new EF5[](logN + 1);
        zetaPow2[0] = zeta;
        for (uint256 i = 1; i <= logN; ++i) {
            zetaPow2[i] = zetaPow2[i - 1].mul(zetaPow2[i - 1]);
        }
        EF5 zetaN = zetaPow2[logN];
        EF5 zH = zetaN.subBase(1);
        // zeta in the trace subgroup (Plonky3 `OodPointInDomain`).
        if (EF5.unwrap(zH) == 0) revert InvalidProof();

        // zeta is outside the subgroup, so zeta - 1 and zeta - g^-1 are both nonzero.
        EF5 dFirst = zeta.subBase(1);
        EF5 dLast = zeta.subBase(_gNInv);
        EF5 zHOverBoth = zH.mul(dFirst.mul(dLast).inv());

        ConstraintInputs memory io;
        io.alpha = alpha;
        io.publicValues = pv;
        io.zetaPow2 = zetaPow2;
        io.isFirstRow = zHOverBoth.mul(dLast);
        io.isLastRow = zHOverBoth.mul(dFirst);
        io.isTransition = dLast;
        uint256 rowBytes = traceWidth * EF_BYTES;
        io.mainLocal = base + HEADER_BYTES + EXT_DEGREE * EF_BYTES;
        uint256 quotientOff = io.mainLocal + rowBytes;
        if (opensNextRow) {
            io.mainNext = quotientOff;
            quotientOff += rowBytes;
        }

        EF5 rhs = _recomposeQuotient(zetaN, quotientOff).mul(zH);
        if (EF5.unwrap(_evalConstraints(io)) != EF5.unwrap(rhs)) revert InvalidProof();
    }

    /// @dev `Q(zeta) = (-k)^-1 * sum_i prod_{j != i} Z_j(zeta) * Q_i(zeta)`, where chunk `i` lives on
    ///      the coset `3 * g_Q^i * <g_Q^k>` of size N, so `Z_j(zeta) = zeta^N * 3^-N * w_k^-j - 1`, and
    ///      `Q_i = sum_d v_{i,d} X^d` reassembles the chunk from its 5 opened base coordinates.
    function _recomposeQuotient(EF5 zetaN, uint256 quotientOff) private view returns (EF5) {
        uint256 k = numQuotientChunks;
        EF5[] memory z = new EF5[](k);
        EF5[] memory prefix = new EF5[](k);
        {
            EF5 u = zetaN.mulBase(_shiftPowNInv);
            uint256 wInv = _omegaKInv;
            uint256 wPow = 1;
            EF5 run = KoalaBear5.ONE;
            for (uint256 j = 0; j < k; ++j) {
                EF5 zj = u.mulBase(wPow).subBase(1);
                z[j] = zj;
                prefix[j] = run;
                run = run.mul(zj);
                wPow = mulmod(wPow, wInv, P);
            }
        }
        EF5 acc = KoalaBear5.ZERO;
        EF5 suffix = KoalaBear5.ONE;
        for (uint256 i = k; i > 0;) {
            unchecked {
                --i;
            }
            EF5 coeff = prefix[i].mul(suffix);
            acc = acc.add(coeff.mul(_chunkAt(quotientOff, i)));
            suffix = suffix.mul(z[i]);
        }
        return acc.mulBase(_negKInv);
    }

    /// @dev Chunk `i` at zeta from its five base-coordinate openings `v_0..v_4`: Horner in `X`.
    function _chunkAt(uint256 quotientOff, uint256 i) private pure returns (EF5 q) {
        uint256 off;
        unchecked {
            off = quotientOff + i * (EXT_DEGREE * EF_BYTES);
        }
        q = KoalaBear5.loadCalldataMontLE(off + 4 * EF_BYTES);
        q = _mulX(q).add(KoalaBear5.loadCalldataMontLE(off + 3 * EF_BYTES));
        q = _mulX(q).add(KoalaBear5.loadCalldataMontLE(off + 2 * EF_BYTES));
        q = _mulX(q).add(KoalaBear5.loadCalldataMontLE(off + EF_BYTES));
        q = _mulX(q).add(KoalaBear5.loadCalldataMontLE(off));
    }

    /// @dev `a * X` in F_p[X] / (X^5 + X^2 - 1): `X^5 = 1 - X^2`.
    function _mulX(EF5 a) private pure returns (EF5) {
        (uint256 a0, uint256 a1, uint256 a2, uint256 a3, uint256 a4) = KoalaBear5.unpack(a);
        return KoalaBear5.pack(a4, a0, addmod(a1, P - a4, P), a2, a3);
    }

    /// @dev `p3-uni-stark` transcript domain-separator seed of the pinned shape.
    function _starkSeed() internal pure virtual returns (bytes memory);

    /// @dev Folds the AIR's constraints at zeta: `acc = acc * alpha + c_j` in Plonky3 evaluation order.
    function _evalConstraints(ConstraintInputs memory io) internal pure virtual returns (EF5);
}
// forge-lint: disable-end(require-revert-in-loop)
