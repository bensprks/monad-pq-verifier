// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {KeccakSponge} from "../../src/crypto/KeccakSponge.sol";
import {IPcsVerifier} from "../../src/interfaces/IPcsVerifier.sol";
import {IStarkVerifier} from "../../src/interfaces/IStarkVerifier.sol";
import {HidingFriCore} from "../../src/pcs/HidingFriCore.sol";
import {HidingFriVerifier} from "../../src/pcs/HidingFriVerifier.sol";
import {UniStarkVerifier} from "../../src/stark/UniStarkVerifier.sol";
import {FibonacciStarkVerifier} from "./generated/FibonacciStarkVerifier.sol";
import {FibonacciAltStarkVerifier} from "./generated/FibonacciAltStarkVerifier.sol";
import {CubicMixStarkVerifier} from "./generated/CubicMixStarkVerifier.sol";
import {BoolStarkVerifier} from "./generated/BoolStarkVerifier.sol";
import {Sha256BlocksStarkVerifier} from "./generated/Sha256BlocksStarkVerifier.sol";
import {Sha256BlocksProgramStarkVerifier} from "./generated/Sha256BlocksProgramStarkVerifier.sol";

/// @dev Minimal concrete verifier for exercising `UniStarkVerifier`'s constructor and constraint checks.
contract ConfigProbe is UniStarkVerifier {
    constructor(StarkParams memory sp, FriParams memory fp) UniStarkVerifier(sp, fp) {}

    function _starkSeed() internal pure virtual override returns (bytes memory) {
        return new bytes(64);
    }

    function _evalConstraints(ConstraintInputs memory) internal pure override returns (EF5) {
        return KoalaBear5.ZERO;
    }

    function checkConstraintsAt(bytes calldata proof, uint256[] memory pv, EF5 alpha, EF5 zeta) external view {
        uint256 base;
        assembly ("memory-safe") {
            base := proof.offset
        }
        _checkConstraints(base, pv, alpha, zeta, new EF5[](0));
    }
}

/// @dev Variant with an undersized `_starkSeed` (< 32 bytes) to test constructor rejection.
contract ShortSeedProbe is ConfigProbe {
    constructor(StarkParams memory sp, FriParams memory fp) ConfigProbe(sp, fp) {}

    function _starkSeed() internal pure override returns (bytes memory) {
        return new bytes(31);
    }
}

/// @title UniStarkVerifierTest
/// @notice Differential tests of the generated uni-STARK verifiers against proofs produced and
///         accepted by the Rust prover (`aux_stark`, the merged-quotient fork of Plonky3
///         `p3-uni-stark`, ZK, `HidingFriPcs`), and structured rejection tests:
///         a mutation in every proof section, non-canonical `x + p` encodings, wrong public inputs,
///         trailing/truncated calldata, and proofs for differently pinned configurations.
contract UniStarkVerifierTest is Test {
    using stdJson for string;

    string private constant FIB = "test/fixtures/stark/fib/";
    string private constant FIB_ALT = "test/fixtures/stark/fib_alt/";
    string private constant MIX = "test/fixtures/stark/mix/";
    string private constant BOOL = "test/fixtures/stark/bool/";
    string private constant SHA = "test/fixtures/stark/sha256/";

    uint256 private constant P = KoalaBear5.P;

    IStarkVerifier private fib;
    IStarkVerifier private fibAlt;
    IStarkVerifier private mix;
    IStarkVerifier private boolAir;
    IStarkVerifier private sha;
    IStarkVerifier private shaProgram;

    function setUp() public {
        fib = new FibonacciStarkVerifier();
        fibAlt = new FibonacciAltStarkVerifier();
        mix = new CubicMixStarkVerifier();
        boolAir = new BoolStarkVerifier();
        sha = new Sha256BlocksStarkVerifier();
        shaProgram = new Sha256BlocksProgramStarkVerifier();
    }

    // ---------------------------------------------------------------- acceptance

    function test_AcceptsPlonky3Proofs_Fibonacci() public view {
        _acceptAll(fib, FIB);
    }

    function test_AcceptsPlonky3Proofs_CubicMix() public view {
        _acceptAll(mix, MIX);
    }

    function test_AcceptsPlonky3Proof_AltConfig() public view {
        _acceptAll(fibAlt, FIB_ALT);
    }

    /// @dev Exercises `opensNextRow == false`, `numPublicValues == 0`, and 1-constraint codegen.
    function test_AcceptsPlonky3Proofs_Bool() public view {
        assertFalse(UniStarkVerifier(address(boolAir)).opensNextRow());
        assertEq(UniStarkVerifier(address(boolAir)).numPublicValues(), 0);
        _acceptAll(boolAir, BOOL);
    }

    /// @dev Two chained SHA-256 compressions; the public values are the digest as 16-bit limbs.
    function test_AcceptsPlonky3Proof_Sha256Blocks() public view {
        assertEq(UniStarkVerifier(address(sha)).numPublicValues(), 16);
        _acceptAll(sha, SHA);
        (, uint32[] memory pis,) = _load(SHA);
        for (uint256 i = 0; i < pis.length; ++i) {
            assertLt(pis[i], 1 << 16);
        }
    }

    /// @dev The same AIR with its constraints run as `ConstraintProgram` bytecode instead of straight-line
    ///      Solidity: same fixture, same pinned configuration, a third of the runtime code.
    function test_AcceptsPlonky3Proof_Sha256BlocksProgram() public view {
        _acceptAll(shaProgram, SHA);
        assertLt(address(shaProgram).code.length, address(sha).code.length);
    }

    /// @dev The claims the STARK hands to the PCS internally equal the exporter's standalone claims:
    ///      a plain `HidingFriVerifier` with the same PCS layout accepts them from the exported transcript state.
    function test_PlainPcsVerifierAcceptsTheSameOpening() public {
        _checkStandalonePcs(FIB);
        _checkStandalonePcs(MIX);
        _checkStandalonePcs(BOOL);
        _checkStandalonePcs(SHA);
    }

    function test_ReportsGas() public {
        _reportGas(fib, FIB, "Fibonacci");
        _reportGas(mix, MIX, "CubicMix");
        _reportGas(boolAir, BOOL, "Bool");
        _reportGas(sha, SHA, "Sha256Blocks");
        _reportGas(shaProgram, SHA, "Sha256BlocksProgram");
    }

    // ---------------------------------------------------------------- rejection

    function test_RejectsMutationInEveryProofSection_Fibonacci() public {
        _rejectSectionMutations(fib, FIB);
    }

    function test_RejectsMutationInEveryProofSection_CubicMix() public {
        _rejectSectionMutations(mix, MIX);
    }

    function test_RejectsMutationInEveryProofSection_Bool() public {
        _rejectSectionMutations(boolAir, BOOL);
    }

    function test_RejectsMutationInEveryProofSection_Sha256Blocks() public {
        _rejectSectionMutations(sha, SHA);
    }

    function test_RejectsMutationInEveryProofSection_Sha256BlocksProgram() public {
        _rejectSectionMutations(shaProgram, SHA);
    }

    function test_RejectsNonCanonicalEncodings() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(MIX);
        string[13] memory fieldSections = [
            "ood_pow",
            "opened_trace_local",
            "opened_trace_next",
            "opened_quotient",
            "opened_random",
            "pcs_random_openings",
            "pcs_batch_pow",
            "pcs_final_poly",
            "pcs_query_pow",
            "pcs_input_openings",
            "pcs_fri_openings",
            "opened_quotient",
            "opened_trace_local"
        ];
        for (uint256 i = 0; i < fieldSections.length; ++i) {
            uint256[2] memory sec = _section(json, fieldSections[i]);
            // First element of the section, and (for repeated names) its last element.
            uint256 off = i < 11 ? sec[0] : sec[1] - 4;
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            mix.verify(pis, _addPLE(proof, off));
        }

        // Public inputs are canonical field elements: `x + p` fits in uint32 and must be rejected.
        uint32[] memory bad = _copy(pis);
        bad[0] = uint32(uint256(pis[0]) + P);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        mix.verify(bad, proof);
    }

    function test_RejectsWrongPublicInputs() public {
        _rejectWrongPublicInputs(fib, FIB);
        _rejectWrongPublicInputs(mix, MIX);
        _rejectWrongPublicInputs(sha, SHA);
    }

    function test_RejectsProofForAnotherStatement() public {
        (, uint32[] memory pis, bytes memory proof) = _load(FIB);
        (, uint32[] memory otherPis, bytes memory otherProof) = _loadAt(FIB, 1);
        vm.expectRevert();
        fib.verify(otherPis, proof);
        vm.expectRevert();
        fib.verify(pis, otherProof);
    }

    function test_RejectsTrailingAndTruncatedCalldata() public {
        (, uint32[] memory pis, bytes memory proof) = _load(FIB);
        vm.expectRevert();
        fib.verify(pis, bytes.concat(proof, hex"00"));

        bytes memory shortProof = new bytes(proof.length - 1);
        for (uint256 i = 0; i < shortProof.length; ++i) {
            shortProof[i] = proof[i];
        }
        vm.expectRevert();
        fib.verify(pis, shortProof);

        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        fib.verify(pis, new bytes(67));
    }

    function test_RejectsProofsForOtherConfigurations() public {
        (, uint32[] memory fibPis, bytes memory fibProof) = _load(FIB);
        (, uint32[] memory altPis, bytes memory altProof) = _load(FIB_ALT);
        (, uint32[] memory mixPis, bytes memory mixProof) = _load(MIX);

        // Same AIR and proof shape, different pinned PoW/FRI parameters.
        vm.expectRevert();
        fibAlt.verify(fibPis, fibProof);
        vm.expectRevert();
        fib.verify(altPis, altProof);

        // Different AIR.
        vm.expectRevert();
        fib.verify(mixPis, mixProof);
        vm.expectRevert();
        mix.verify(fibPis, fibProof);
    }

    function test_RejectsNonZeroOodPowWitnessWhenBudgetIsZero() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(FIB_ALT);
        uint256 off = _section(json, "ood_pow")[0];
        bytes memory bad = bytes.concat(proof);
        bad[off] = 0x01;
        vm.expectRevert(KeccakSponge.InvalidProofOfWork.selector);
        fibAlt.verify(pis, bad);
    }

    function test_StarkVerifiersDoNotExposeVerifyOpening() public {
        (string memory json, bytes memory pcsProof, bytes memory claims) = _loadPcs(FIB);
        bytes32 state = json.readBytes32(".pcs.transcript_state");
        bytes32[] memory roots = json.readBytes32Array(".pcs.commitments");
        // STARK verifiers do not inherit IPcsVerifier: calling `verifyOpening` hits empty fallback.
        (bool ok, bytes memory ret) =
            address(fib).staticcall(abi.encodeCall(IPcsVerifier.verifyOpening, (state, roots, claims, pcsProof)));
        assertFalse(ok);
        assertEq(ret.length, 0);

        // The plain PCS verifier for the same layout expects one root per commitment, not per matrix.
        HidingFriVerifier pcs = _pcsFor(json);
        pcs.verifyOpening(state, roots, claims, pcsProof);
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        pcs.verifyOpening(state, new bytes32[](1), claims, pcsProof);
    }

    function test_RejectsSwappedQuotientChunksAndZetaInSubgroup() public {
        // 1. Swapping quotient chunk 0 and chunk 1 (100 bytes each) must fail constraint/PCS checks.
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(FIB);
        uint256 qOff = _section(json, "opened_quotient")[0];
        bytes memory swapped = bytes.concat(proof);
        for (uint256 i = 0; i < 100; ++i) {
            bytes1 tmp = swapped[qOff + i];
            swapped[qOff + i] = swapped[qOff + 100 + i];
            swapped[qOff + 100 + i] = tmp;
        }
        vm.expectRevert();
        fib.verify(pis, swapped);

        // The randomizer shares the quotient matrix: swapping its opening with the last chunk's must fail.
        uint256 rOff = _section(json, "opened_random")[0];
        uint256 lastOff = rOff - 100;
        swapped = bytes.concat(proof);
        for (uint256 i = 0; i < 100; ++i) {
            bytes1 tmp = swapped[lastOff + i];
            swapped[lastOff + i] = swapped[rOff + i];
            swapped[rOff + i] = tmp;
        }
        vm.expectRevert();
        fib.verify(pis, swapped);

        // 2. `zeta` in the trace subgroup (`zeta = 1`, so `zH = zeta^N - 1 == 0`) reverts with InvalidProof().
        ConfigProbe probe = new ConfigProbe(_probeStarkParams(), _probeFriParams());
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        probe.checkConstraintsAt(proof, new uint256[](3), KoalaBear5.ONE, KoalaBear5.ONE);
    }

    function test_ConfigHashesAreDistinct() public view {
        bytes32 a = fib.configHash();
        bytes32 b = fibAlt.configHash();
        bytes32 c = mix.configHash();
        bytes32 d = boolAir.configHash();
        assertTrue(a != bytes32(0) && b != bytes32(0) && c != bytes32(0) && d != bytes32(0));
        assertTrue(a != b && a != c && a != d && b != c && b != d && c != d);
    }

    function test_RejectsInvalidConfigurations() public {
        UniStarkVerifier.StarkParams memory sp = _probeStarkParams();
        UniStarkVerifier.FriParams memory fp = _probeFriParams();
        new ConfigProbe(sp, fp);

        // Hiding budget: N = 64 mask rows cannot cover 2 * (5 * 2 + 23) disclosed evaluations.
        fp.numQueries = 23;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        fp.numQueries = 8;

        // More than 8 quotient chunks (constraint degree > 4) are not supported.
        sp.logNumQuotientChunks = 4;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        sp.logNumQuotientChunks = 0;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        sp.logNumQuotientChunks = 2;

        // Grinding beyond what the challenger can sample (> 30 bits).
        sp.oodPowBits = 31;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        sp.oodPowBits = 8;

        fp.batchPowBits = 31;
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        new ConfigProbe(sp, fp);
        fp.batchPowBits = 0;

        fp.commitPowBits = 31;
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        new ConfigProbe(sp, fp);
        fp.commitPowBits = 0;

        fp.queryPowBits = 31;
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        new ConfigProbe(sp, fp);
        fp.queryPowBits = 0;

        // Remaining StarkParams bounds: set valid FRI schedule for logTraceHeight == 0 so
        // HidingFriCore succeeds and UniStarkVerifier's `logN == 0` check is exercised directly.
        sp.logTraceHeight = 0;
        fp.logFinalPolyLen = 0;
        fp.logArities = new uint256[](1);
        fp.logArities[0] = 1;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        sp = _probeStarkParams();
        fp = _probeFriParams();

        sp.traceWidth = 0;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        sp.traceWidth = 4097;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        sp.traceWidth = 2;

        sp.numPublicValues = 4097;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);
        sp.numPublicValues = 3;

        // logN + logNumQuotientChunks > 24 (here 22 + 3 = 25, while ldeH = 22 + 1 + 1 = 24 passes PCS).
        sp.logTraceHeight = 22;
        sp.logNumQuotientChunks = 3;
        fp.logBlowup = 1;
        fp.logFinalPolyLen = 2;
        fp.logArities = new uint256[](7);
        for (uint256 i = 0; i < 7; ++i) {
            fp.logArities[i] = 3;
        }
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ConfigProbe(sp, fp);

        // Short _starkSeed (< 32 bytes).
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new ShortSeedProbe(_probeStarkParams(), _probeFriParams());
    }

    // ---------------------------------------------------------------- helpers

    function _acceptAll(IStarkVerifier v, string memory dir) private view {
        string memory json = vm.readFile(string.concat(dir, "fixture.json"));
        uint256 n;
        for (;; ++n) {
            if (!vm.keyExistsJson(json, string.concat(".proofs[", vm.toString(n), "]"))) break;
            (, uint32[] memory pis, bytes memory proof) = _loadAt(dir, n);
            v.verify(pis, proof);
        }
        assertGt(n, 0);
    }

    function _checkStandalonePcs(string memory dir) private {
        (string memory json, bytes memory pcsProof, bytes memory claims) = _loadPcs(dir);
        _pcsFor(json)
            .verifyOpening(
                json.readBytes32(".pcs.transcript_state"), json.readBytes32Array(".pcs.commitments"), claims, pcsProof
            );
    }

    /// @dev A plain `HidingFriVerifier` with the PCS layout `UniStarkVerifier` pins for this fixture:
    ///      commitments (trace, quotient), widths `[W, 5 * (k + 1)]`, the trace opened at one or two
    ///      points and the quotient matrix at one.
    function _pcsFor(string memory json) private returns (HidingFriVerifier) {
        uint256 k = json.readUint(".config.num_quotient_chunks");
        uint256[] memory widths = new uint256[](2);
        uint256[] memory points = new uint256[](2);
        widths[0] = json.readUint(".config.trace_width");
        points[0] = json.readBool(".config.opens_next_row") ? 2 : 1;
        widths[1] = 5 * (k + 1);
        points[1] = 1;
        uint256[] memory groups = new uint256[](2);
        groups[0] = 1;
        groups[1] = 1;
        return new HidingFriVerifier(
            HidingFriCore.Config({
                logTraceHeight: json.readUint(".config.log_trace_height"),
                logBlowup: json.readUint(".config.log_blowup"),
                logFinalPolyLen: json.readUint(".config.log_final_poly_len"),
                numQueries: json.readUint(".config.num_queries"),
                batchPowBits: json.readUint(".config.batch_pow_bits"),
                commitPowBits: json.readUint(".config.commit_pow_bits"),
                queryPowBits: json.readUint(".config.query_pow_bits"),
                publicWidths: widths,
                numPoints: points,
                matricesPerCommitment: groups,
                logArities: json.readUintArray(".config.log_arities"),
                pcsSeed: json.readBytes(".config.pcs_seed"),
                friSeed: json.readBytes(".config.fri_seed")
            })
        );
    }

    /// @dev The opening proof and the claims blob the STARK verifier hands to the PCS: per matrix and
    ///      point, the point then the claimed values, which are the proof's opened sections.
    function _loadPcs(string memory dir)
        private
        view
        returns (string memory json, bytes memory pcsProof, bytes memory claims)
    {
        bytes memory proof;
        (json,, proof) = _load(dir);
        pcsProof = _slice(proof, json.readUint(".pcs.proof_offset"), proof.length);
        bytes memory pts = json.readBytes(".pcs.points");
        bytes memory zeta = _slice(pts, 0, 20);
        claims = bytes.concat(zeta, _sectionBytes(json, proof, "opened_trace_local"));
        if (json.readBool(".config.opens_next_row")) {
            claims = bytes.concat(claims, _slice(pts, 20, 40), _sectionBytes(json, proof, "opened_trace_next"));
        }
        claims = bytes.concat(
            claims, zeta, _sectionBytes(json, proof, "opened_quotient"), _sectionBytes(json, proof, "opened_random")
        );
    }

    function _sectionBytes(string memory json, bytes memory proof, string memory name)
        private
        pure
        returns (bytes memory)
    {
        uint256[2] memory sec = _section(json, name);
        return _slice(proof, sec[0], sec[1]);
    }

    function _reportGas(IStarkVerifier v, string memory path, string memory name) private {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(path);
        uint256 g = gasleft();
        v.verify(pis, proof);
        uint256 total = g - gasleft();
        bytes memory pcsProof;
        bytes memory claims;
        (json, pcsProof, claims) = _loadPcs(path);
        bytes32 state = json.readBytes32(".pcs.transcript_state");
        bytes32[] memory roots = json.readBytes32Array(".pcs.commitments");
        HidingFriVerifier pcsVerifier = _pcsFor(json);
        g = gasleft();
        pcsVerifier.verifyOpening(state, roots, claims, pcsProof);
        uint256 pcs = g - gasleft();
        emit log_named_string("air", name);
        emit log_named_uint("  proof bytes", proof.length);
        emit log_named_uint("  verify gas (execution, foundry)", total);
        emit log_named_uint("  plain HidingFriVerifier verifyOpening gas", pcs);
    }

    function _rejectSectionMutations(IStarkVerifier v, string memory path) private {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(path);
        string[14] memory names = [
            "trace_commitment",
            "quotient_commitment",
            "ood_pow",
            "opened_trace_local",
            "opened_trace_next",
            "opened_quotient",
            "opened_random",
            "pcs_random_openings",
            "pcs_batch_pow",
            "pcs_commit_phase",
            "pcs_final_poly",
            "pcs_query_pow",
            "pcs_input_openings",
            "pcs_fri_openings"
        ];
        bool opensNext = json.readBool(".config.opens_next_row");
        for (uint256 i = 0; i < names.length; ++i) {
            if (!opensNext && i == 4) {
                assertFalse(vm.keyExistsJson(json, ".sections.opened_trace_next"), "expected no opened_trace_next");
                continue;
            }
            uint256[2] memory sec = _section(json, names[i]);
            assertGt(sec[1], sec[0], names[i]);
            // First, middle and last byte of every section; the low bit keeps field elements canonical
            // in the low byte and perturbs the high byte otherwise.
            uint256[3] memory offs = [sec[0], (sec[0] + sec[1]) / 2, sec[1] - 1];
            for (uint256 j = 0; j < 3; ++j) {
                bytes memory bad = bytes.concat(proof);
                bad[offs[j]] = bytes1(uint8(bad[offs[j]]) ^ 1);
                vm.expectRevert();
                v.verify(pis, bad);
            }
        }
        // The sections tile the proof exactly.
        assertEq(_section(json, "trace_commitment")[0], 0);
        assertEq(_section(json, "pcs_fri_openings")[1], proof.length);
    }

    function _rejectWrongPublicInputs(IStarkVerifier v, string memory path) private {
        (, uint32[] memory pis, bytes memory proof) = _load(path);
        for (uint256 i = 0; i < pis.length; ++i) {
            uint32[] memory bad = _copy(pis);
            bad[i] = uint32(addmod(pis[i], 1, P));
            vm.expectRevert();
            v.verify(bad, proof);
        }
        uint32[] memory longer = new uint32[](pis.length + 1);
        for (uint256 i = 0; i < pis.length; ++i) {
            longer[i] = pis[i];
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        v.verify(longer, proof);
        uint32[] memory shorter = new uint32[](pis.length - 1);
        for (uint256 i = 0; i < shorter.length; ++i) {
            shorter[i] = pis[i];
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        v.verify(shorter, proof);
    }

    function _probeStarkParams() private pure returns (UniStarkVerifier.StarkParams memory) {
        return UniStarkVerifier.StarkParams({
            logTraceHeight: 6,
            traceWidth: 2,
            numPublicValues: 3,
            logNumQuotientChunks: 2,
            opensNextRow: true,
            oodPowBits: 8,
            airDigest: bytes32(uint256(1))
        });
    }

    function _probeFriParams() private pure returns (UniStarkVerifier.FriParams memory fp) {
        fp.logBlowup = 2;
        fp.logFinalPolyLen = 2;
        fp.numQueries = 8;
        fp.logArities = new uint256[](2);
        fp.logArities[0] = 3;
        fp.logArities[1] = 2;
        fp.pcsSeed = hex"00";
        fp.friSeed = hex"00";
    }

    function _load(string memory dir)
        private
        view
        returns (string memory json, uint32[] memory pis, bytes memory proof)
    {
        return _loadAt(dir, 0);
    }

    /// @dev Proof `i` of a fixture: raw `proofs[i].file` next to the metadata-only `fixture.json`.
    function _loadAt(string memory dir, uint256 i)
        private
        view
        returns (string memory json, uint32[] memory pis, bytes memory proof)
    {
        json = vm.readFile(string.concat(dir, "fixture.json"));
        string memory key = string.concat(".proofs[", vm.toString(i), "]");
        pis = _readPis(json, string.concat(key, ".public_inputs"));
        proof = vm.readFileBinary(string.concat(dir, json.readString(string.concat(key, ".file"))));
    }

    function _readPis(string memory json, string memory key) private pure returns (uint32[] memory pis) {
        uint256[] memory raw = json.readUintArray(key);
        pis = new uint32[](raw.length);
        for (uint256 i = 0; i < raw.length; ++i) {
            pis[i] = uint32(raw[i]);
        }
    }

    function _section(string memory json, string memory name) private pure returns (uint256[2] memory r) {
        uint256[] memory a = json.readUintArray(string.concat(".sections.", name));
        r = [a[0], a[1]];
    }

    function _copy(uint32[] memory a) private pure returns (uint32[] memory b) {
        b = new uint32[](a.length);
        for (uint256 i = 0; i < a.length; ++i) {
            b[i] = a[i];
        }
    }

    function _slice(bytes memory a, uint256 from, uint256 to) private pure returns (bytes memory b) {
        b = new bytes(to - from);
        for (uint256 i = 0; i < b.length; ++i) {
            b[i] = a[from + i];
        }
    }

    /// @dev Replaces the 4-byte little-endian field element at `off` with its non-canonical `x + p`.
    function _addPLE(bytes memory a, uint256 off) private pure returns (bytes memory b) {
        b = bytes.concat(a);
        uint256 x = uint256(uint8(b[off])) | (uint256(uint8(b[off + 1])) << 8) | (uint256(uint8(b[off + 2])) << 16)
            | (uint256(uint8(b[off + 3])) << 24);
        x += P;
        assert(x < 1 << 32);
        b[off] = bytes1(uint8(x));
        b[off + 1] = bytes1(uint8(x >> 8));
        b[off + 2] = bytes1(uint8(x >> 16));
        b[off + 3] = bytes1(uint8(x >> 24));
    }
}
