// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(require-revert-in-loop)
// Bounded public-input loops intentionally revert on non-canonical elements.
import {IStarkVerifier} from "../interfaces/IStarkVerifier.sol";
import {HidingFriCore} from "../pcs/HidingFriCore.sol";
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
///      Opening verification stays in `HidingFriCore`, keeping `IStarkVerifier` decoupled from `IPcsVerifier`.
///      Supported shapes: no preprocessed columns, at most 8 quotient chunks (constraint degree <= 4).
///
///      Optional challenge (aux) phase (`_auxParams`, the `monad-pq-zk/uni-stark-aux` fork of
///      `p3-uni-stark` in `prover/src/aux_stark`): after the trace root and public values, the
///      transcript yields `numChallenges` KoalaBear^5 challenges; the prover then commits an aux trace
///      of `width` extension columns (each as 5 base columns) and its root is observed before
///      `alpha`. Constraints read the aux columns at `zeta` and `zeta * g`, the challenges, and
///      `numChallengeValues` values the verifier derives from the public inputs and the challenges
///      (`_challengeValues`, overridden by the application; it may read only the public inputs, the
///      challenges and deployment-time constants). Without an aux phase, proofs,
///      transcript and `configHash` are exactly those of `p3-uni-stark`.
///
///      Proof layout (no ABI padding; field elements are 4-byte little-endian Montgomery, `< P`):
///      `[0, 96)`   random, trace and quotient Merkle roots (the PCS commitment order),
///      `[96, 128)` aux Merkle root (only with an aux phase),
///      then the out-of-domain PoW witness (4 bytes, zero when `oodPowBits == 0`),
///      then the opened values as KoalaBear^5 elements (20 bytes each): random polynomial at `zeta`
///      (5), trace at `zeta` (W), trace at `zeta * g` (W, when the AIR reads the next row), each
///      quotient chunk's 5 base coordinates at `zeta`, and with an aux phase the aux matrix's
///      `5 * width` base coordinates at `zeta` and at `zeta * g`; then the `HidingFriCore` opening proof.
abstract contract UniStarkVerifier is HidingFriCore, IStarkVerifier {
    using KoalaBear5 for EF5;

    error InvalidStarkConfig();

    uint256 private constant P = KoalaBear5.P;
    uint256 private constant EF_BYTES = 20; // one KoalaBear^5 element on the wire
    uint256 private constant EXT_DEGREE = 5;
    uint256 private constant MAX_LOG_QUOTIENT_CHUNKS = 3; // 2 + 8 (+ 1 aux) matrices within HidingFriVerifier's 16
    uint256 private constant MAX_AUX_CHALLENGES = 8;
    uint256 private constant MAX_AUX_WIDTH = 64;
    uint256 private constant MAX_CHALLENGE_VALUES = 64;

    /// @dev Domain separator of `configHash`, versioned with the proof format.
    bytes32 private constant CONFIG_DOMAIN =
        keccak256("monad-pq-verifier/UniStarkVerifier/v1 p3-uni-stark ZK HidingFriPcs KoalaBear5 Keccak-256");
    /// @dev Extends `configHash` for verifiers with an aux phase.
    bytes32 private constant AUX_DOMAIN =
        keccak256("monad-pq-verifier/UniStarkVerifier/aux/v1 monad-pq-zk/uni-stark-aux");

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

    /// @notice Shape of the optional challenge (aux) phase; all zero without one.
    struct AuxParams {
        uint256 numChallenges; // KoalaBear^5 challenges drawn after the trace root and public values
        uint256 width; // aux trace width in KoalaBear^5 columns
        uint256 numChallengeValues; // values `_challengeValues` derives from public inputs and challenges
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
        EF5[] auxLocal; // aux columns at zeta (empty without an aux phase)
        EF5[] auxNext; // aux columns at zeta * g
        EF5[] challenges; // aux challenges
        EF5[] challengeValues; // `_challengeValues(publicValues, challenges)`
    }

    uint256 public immutable traceWidth;
    uint256 public immutable numPublicValues;
    uint256 public immutable numQuotientChunks;
    bool public immutable opensNextRow;
    uint256 public immutable oodPowBits;
    bytes32 public immutable airDigest;
    uint256 public immutable numAuxChallenges;
    uint256 public immutable auxWidth;
    uint256 public immutable numChallengeValues;
    bytes32 private immutable _configHash;

    uint256 private immutable _headerBytes; // Merkle roots + out-of-domain PoW witness

    uint256 private immutable _openedBytes; // opened values section
    uint256 private immutable _gN; // generator of the size-N trace subgroup
    uint256 private immutable _gNInv;
    uint256 private immutable _shiftPowNInv; // 3^-N: chunk domains are cosets of shift 3 * g_Q^i
    uint256 private immutable _omegaKInv; // inverse of the order-k root of unity g_Q^N
    uint256 private immutable _negKInv; // (-k)^-1: every chunk's leave-one-out denominator is -k

    constructor(StarkParams memory sp, FriParams memory fp) HidingFriCore(_pcsConfig(sp, fp)) {
        uint256 logN = sp.logTraceHeight;
        uint256 k = 1 << sp.logNumQuotientChunks;
        AuxParams memory ap = _auxParams();
        uint256 maxPoints = sp.opensNextRow || ap.width != 0 ? 2 : 1;
        // `logN + 1 + logBlowup <= 24` is enforced by HidingFriVerifier.
        if (
            logN == 0 || sp.traceWidth == 0 || sp.traceWidth > 4096 || sp.numPublicValues > 4096
                || logN + sp.logNumQuotientChunks > 24 || sp.oodPowBits > 30 || _starkSeed().length < 32
        ) revert InvalidStarkConfig();
        // An aux phase has both challenges and aux columns; challenge values need challenges.
        if (
            (ap.numChallenges == 0) != (ap.width == 0) || (ap.numChallenges == 0 && ap.numChallengeValues != 0)
                || ap.numChallenges > MAX_AUX_CHALLENGES || ap.width > MAX_AUX_WIDTH
                || ap.numChallengeValues > MAX_CHALLENGE_VALUES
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
        numAuxChallenges = ap.numChallenges;
        auxWidth = ap.width;
        numChallengeValues = ap.numChallengeValues;
        _headerBytes = (ap.width == 0 ? 3 : 4) * 32 + 4;
        uint256 traceRows = sp.opensNextRow ? 2 : 1;
        _openedBytes = (EXT_DEGREE + sp.traceWidth * traceRows + EXT_DEGREE * k + 2 * EXT_DEGREE * ap.width) * EF_BYTES;

        uint256 gN = _twoAdicGenerator(logN);
        _gN = gN;
        _gNInv = KoalaBear5.invBase(gN);
        _shiftPowNInv = KoalaBear5.invBase(KoalaBear5.powBase(KoalaBear5.GENERATOR, 1 << logN));
        _omegaKInv = KoalaBear5.invBase(_twoAdicGenerator(sp.logNumQuotientChunks));
        _negKInv = KoalaBear5.invBase(P - k);

        bytes32 h = keccak256(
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
        if (ap.width != 0) {
            h = keccak256(abi.encode(h, AUX_DOMAIN, ap.numChallenges, ap.width, ap.numChallengeValues));
        }
        _configHash = h;
    }

    /// @dev PCS layout of a ZK uni-STARK: commitments (random, trace, quotient[, aux]); the random
    ///      polynomial and each quotient chunk are 5 base columns opened at zeta, the trace is
    ///      opened at zeta (and zeta * g), the aux matrix (5 base columns per extension column) at
    ///      zeta and zeta * g. All matrices live on the doubled trace domain.
    function _pcsConfig(StarkParams memory sp, FriParams memory fp) private pure returns (Config memory cfg) {
        if (sp.logNumQuotientChunks == 0 || sp.logNumQuotientChunks > MAX_LOG_QUOTIENT_CHUNKS) {
            revert InvalidStarkConfig();
        }
        uint256 k = 1 << sp.logNumQuotientChunks;
        uint256 auxW = _auxParams().width;
        uint256 nAux = auxW == 0 ? 0 : 1;
        cfg.publicWidths = new uint256[](2 + k + nAux);
        cfg.numPoints = new uint256[](2 + k + nAux);
        cfg.publicWidths[0] = EXT_DEGREE;
        cfg.numPoints[0] = 1;
        cfg.publicWidths[1] = sp.traceWidth;
        cfg.numPoints[1] = sp.opensNextRow ? 2 : 1;
        for (uint256 i = 0; i < k; ++i) {
            cfg.publicWidths[2 + i] = EXT_DEGREE;
            cfg.numPoints[2 + i] = 1;
        }
        cfg.matricesPerCommitment = new uint256[](3 + nAux);
        cfg.matricesPerCommitment[0] = 1;
        cfg.matricesPerCommitment[1] = 1;
        cfg.matricesPerCommitment[2] = k;
        if (nAux != 0) {
            if (auxW > MAX_AUX_WIDTH) revert InvalidStarkConfig();
            cfg.publicWidths[2 + k] = EXT_DEGREE * auxW;
            cfg.numPoints[2 + k] = 2;
            cfg.matricesPerCommitment[3] = 1;
        }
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

    /// @inheritdoc IStarkVerifier
    function configHash() external view override returns (bytes32) {
        return _configHash;
    }

    /// @inheritdoc IStarkVerifier
    function verify(uint32[] calldata publicInputs, bytes calldata proof) external view override {
        uint256 npv = numPublicValues;
        uint256 openedOff = _headerBytes;
        uint256 pcsOff = openedOff + _openedBytes;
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

        (EF5[] memory challenges, EF5 alpha, EF5 zeta, bytes32 pcsState) = _replayTranscript(base, pvWire);

        _checkConstraints(base, pv, alpha, zeta, challenges);
        _verifyClaims(pcsState, zeta, proof);
    }

    /// @dev Hands the opened values to `HidingFriVerifier` as claims, in PCS order:
    ///      random(zeta), trace(zeta), [trace(zeta * g)], chunk_i(zeta), [aux(zeta), aux(zeta * g)].
    function _verifyClaims(bytes32 pcsState, EF5 zeta, bytes calldata proof) private view {
        uint256 k = numQuotientChunks;
        uint256 rowBytes = traceWidth * EF_BYTES;
        uint256 auxBytes = EXT_DEGREE * auxWidth * EF_BYTES;
        uint256 pt = opensNextRow ? 3 : 2;
        uint256 nClaims = pt + k + (auxBytes == 0 ? 0 : 2);
        EF5[] memory openZ = new EF5[](nClaims);
        uint256[] memory claimValOff = new uint256[](nClaims);
        uint256 base;
        assembly ("memory-safe") {
            base := proof.offset
        }
        uint256 off = base + _headerBytes;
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
        if (auxBytes != 0) {
            openZ[pt + k] = zeta;
            claimValOff[pt + k] = off;
            off += auxBytes;
            openZ[pt + k + 1] = zeta.mulBase(_gN);
            claimValOff[pt + k + 1] = off;
            off += auxBytes;
        }

        // The roots open the proof; `verify` checked that the opening proof `[off, end)` is in bounds.
        _verifyOpening(pcsState, base, openZ, claimValOff, off, base + proof.length);
    }

    /// @dev Replays the `p3-uni-stark` transcript (with the aux phase, if any) up to `zeta` and returns
    ///      the sponge chaining state the opening argument continues from.
    function _replayTranscript(uint256 base, bytes memory pvWire)
        private
        view
        returns (EF5[] memory challenges, EF5 alpha, EF5 zeta, bytes32 pcsState)
    {
        bytes memory seed = _starkSeed();
        KeccakSponge.State memory sponge = KeccakSponge.initEmpty(seed.length + pvWire.length + 4 * 32 + 128);
        KeccakSponge.observeBytes(sponge, seed);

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
        uint256 m = numAuxChallenges;
        challenges = new EF5[](m);
        for (uint256 i = 0; i < m; ++i) {
            challenges[i] = KeccakSponge.sampleEF5(sponge);
        }
        if (m != 0) {
            bytes32 auxRoot;
            assembly ("memory-safe") {
                auxRoot := calldataload(add(base, 96))
            }
            KeccakSponge.observeBytes32(sponge, auxRoot);
        }
        alpha = KeccakSponge.sampleEF5(sponge);

        KeccakSponge.observeBytes32(sponge, quotientRoot);
        KeccakSponge.observeBytes32(sponge, randomRoot);
        KeccakSponge.checkPow(sponge, oodPowBits, base + _headerBytes - 4);
        zeta = KeccakSponge.sampleEF5(sponge);
        // Right after a sample the input buffer holds exactly the last digest.
        pcsState = sponge.outWord;
    }

    /// @dev Selectors, quotient recomposition and the folded-constraint identity at `zeta`.
    function _checkConstraints(uint256 base, uint256[] memory pv, EF5 alpha, EF5 zeta, EF5[] memory challenges)
        internal
        view
    {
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
        io.mainLocal = base + _headerBytes + EXT_DEGREE * EF_BYTES;
        uint256 quotientOff = io.mainLocal + rowBytes;
        if (opensNextRow) {
            io.mainNext = quotientOff;
            quotientOff += rowBytes;
        }
        uint256 a = auxWidth;
        io.auxLocal = new EF5[](a);
        io.auxNext = new EF5[](a);
        if (a != 0) {
            uint256 auxOff = quotientOff + numQuotientChunks * (EXT_DEGREE * EF_BYTES);
            uint256 auxNextOff = auxOff + a * (EXT_DEGREE * EF_BYTES);
            for (uint256 c = 0; c < a; ++c) {
                io.auxLocal[c] = _extAt(auxOff, c);
                io.auxNext[c] = _extAt(auxNextOff, c);
            }
        }
        io.challenges = challenges;
        // Application hook: values bound to the statement through the public inputs, never read from the proof.
        io.challengeValues = numChallengeValues == 0 ? new EF5[](0) : _challengeValues(pv, challenges);
        if (io.challengeValues.length != numChallengeValues) revert InvalidStarkConfig();
        // The constraint fold assumes canonical lanes; at most `MAX_CHALLENGE_VALUES` values.
        for (uint256 k = 0; k < numChallengeValues; ++k) {
            if (!io.challengeValues[k].isCanonical()) revert KoalaBear5.NonCanonicalFieldElement();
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
            acc = acc.add(coeff.mul(_extAt(quotientOff, i)));
            suffix = suffix.mul(z[i]);
        }
        return acc.mulBase(_negKInv);
    }

    /// @dev Extension value `i` of a run of base-coordinate openings (a quotient chunk or an aux column)
    ///      from its five pre-validated values `v_0..v_4`: `sum_d v_d X^d` by Horner in `X`.
    function _extAt(uint256 start, uint256 i) private pure returns (EF5 q) {
        uint256 off;
        unchecked {
            off = start + i * (EXT_DEGREE * EF_BYTES);
        }
        q = KoalaBear5.readCalldataCanonicalLE(off + 4 * EF_BYTES);
        q = KoalaBear5.mulX(q).add(KoalaBear5.readCalldataCanonicalLE(off + 3 * EF_BYTES));
        q = KoalaBear5.mulX(q).add(KoalaBear5.readCalldataCanonicalLE(off + 2 * EF_BYTES));
        q = KoalaBear5.mulX(q).add(KoalaBear5.readCalldataCanonicalLE(off + EF_BYTES));
        q = KoalaBear5.mulX(q).add(KoalaBear5.readCalldataCanonicalLE(off));
    }

    /// @dev Horner evaluation at `y` of a polynomial with canonical (`< P`) base-field coefficients
    ///      packed as 4-byte big-endian words, highest degree first. Generated code uses it for
    ///      periodic columns with long periods.
    function _hornerPacked(bytes memory coeffs, EF5 y) internal pure returns (EF5 acc) {
        uint256 n = coeffs.length / 4;
        for (uint256 i = 0; i < n; ++i) {
            uint256 c;
            assembly ("memory-safe") {
                c := shr(224, mload(add(add(coeffs, 32), mul(i, 4))))
            }
            acc = acc.mul(y).add(EF5.wrap(c));
        }
    }

    /// @dev `p3-uni-stark` transcript domain-separator seed of the pinned shape.
    function _starkSeed() internal pure virtual returns (bytes memory);

    /// @dev Shape of the challenge (aux) phase; the default is none. Read during construction.
    function _auxParams() internal pure virtual returns (AuxParams memory) {}

    /// @dev Challenge-dependent values (e.g. a modulus evaluated at a challenge), derived from the
    ///      canonical public values and the aux challenges. Must return `numChallengeValues` canonical
    ///      values and match the prover's `AuxAir::challenge_values`.
    ///
    ///      SOUNDNESS: this runs after every challenge is drawn, so its inputs are not in the transcript
    ///      unless they come from the public values. Everything it reads must be either fixed at
    ///      deployment (`constant` or `immutable`) or bound by the public values (for example, a
    ///      registry entry whose hash is a public input and is checked here). Never read state a prover
    ///      can influence after seeing a challenge (a mutable registry, another contract's storage, a
    ///      caller-supplied argument): a prover could commit a false trace, learn the challenge, then
    ///      choose that state to satisfy the constraints.
    function _challengeValues(uint256[] memory, EF5[] memory) internal view virtual returns (EF5[] memory) {
        return new EF5[](0);
    }

    /// @dev Folds the AIR's constraints at zeta: `acc = acc * alpha + c_j` in Plonky3 evaluation order.
    function _evalConstraints(ConstraintInputs memory io) internal view virtual returns (EF5);
}
// forge-lint: disable-end(require-revert-in-loop)
