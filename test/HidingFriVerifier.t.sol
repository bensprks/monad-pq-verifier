// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IPcsVerifier} from "../src/interfaces/IPcsVerifier.sol";
import {KeccakSponge} from "../src/crypto/KeccakSponge.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {HidingFriCore} from "../src/pcs/HidingFriCore.sol";
import {HidingFriVerifier} from "../src/pcs/HidingFriVerifier.sol";

/// @title HidingFriVerifierTest
/// @notice End-to-end differential tests verifying real Plonky3 `HidingFriPcs` (`KoalaBear^5`,
///         native Keccak-256) proofs on-chain and asserting 100% rejection under structured
///         adversarial mutations (every proof section, non-canonical `x + p`, non-canonical PoW
///         witnesses, wrong roots/claims, trailing/truncated calldata).
contract HidingFriVerifierTest is Test {
    using stdJson for string;

    struct Fixture {
        HidingFriVerifier verifier;
        bytes32 transcriptState;
        bytes32[] commitments;
        bytes claims;
        bytes proof;
        uint256[2] secRandom;
        uint256[2] secBatchPow;
        uint256[2] secCommitPhase;
        uint256[2] secFinalPoly;
        uint256[2] secQueryPow;
        uint256[2] secInputOpenings;
        uint256[2] secFriOpenings;
    }

    function _config(string memory json) private pure returns (HidingFriCore.Config memory) {
        return HidingFriCore.Config({
            logTraceHeight: json.readUint(".config.log_trace_height"),
            logBlowup: json.readUint(".config.log_blowup"),
            logFinalPolyLen: json.readUint(".config.log_final_poly_len"),
            numQueries: json.readUint(".config.num_queries"),
            batchPowBits: json.readUint(".config.batch_pow_bits"),
            commitPowBits: json.readUint(".config.commit_pow_bits"),
            queryPowBits: json.readUint(".config.query_pow_bits"),
            publicWidths: json.readUintArray(".config.public_widths"),
            numPoints: json.readUintArray(".config.num_points"),
            matricesPerCommitment: json.readUintArray(".config.matrices_per_commitment"),
            logArities: json.readUintArray(".config.log_arities"),
            pcsSeed: json.readBytes(".config.pcs_seed"),
            friSeed: json.readBytes(".config.fri_seed")
        });
    }

    function _loadFixture(string memory path) private returns (Fixture memory f) {
        string memory json = vm.readFile(string.concat(path, "fixture.json"));

        f.verifier = new HidingFriVerifier(_config(json));
        f.transcriptState = json.readBytes32(".transcript_state");
        f.commitments = json.readBytes32Array(".commitments");
        f.claims = vm.readFileBinary(string.concat(path, "claims.bin"));
        f.proof = vm.readFileBinary(string.concat(path, "proof.bin"));

        uint256[] memory r;
        r = json.readUintArray(".sections.random_openings");
        f.secRandom = [r[0], r[1]];
        r = json.readUintArray(".sections.batch_pow");
        f.secBatchPow = [r[0], r[1]];
        r = json.readUintArray(".sections.commit_phase");
        f.secCommitPhase = [r[0], r[1]];
        r = json.readUintArray(".sections.final_poly");
        f.secFinalPoly = [r[0], r[1]];
        r = json.readUintArray(".sections.query_pow");
        f.secQueryPow = [r[0], r[1]];
        r = json.readUintArray(".sections.input_openings");
        f.secInputOpenings = [r[0], r[1]];
        r = json.readUintArray(".sections.fri_openings");
        f.secFriOpenings = [r[0], r[1]];
    }

    function _addModLE(bytes memory buf, uint256 offset) private pure returns (bytes memory mutated) {
        mutated = bytes.concat(buf);
        uint32 le = uint32(uint8(mutated[offset])) | (uint32(uint8(mutated[offset + 1])) << 8)
            | (uint32(uint8(mutated[offset + 2])) << 16) | (uint32(uint8(mutated[offset + 3])) << 24);
        uint32 nonCanon = le + uint32(KoalaBear5.P);
        mutated[offset] = bytes1(uint8(nonCanon));
        mutated[offset + 1] = bytes1(uint8(nonCanon >> 8));
        mutated[offset + 2] = bytes1(uint8(nonCanon >> 16));
        mutated[offset + 3] = bytes1(uint8(nonCanon >> 24));
    }

    function test_AcceptsPlonky3Proof_Arities8And2_MultiBatch_AllPow() public {
        Fixture memory f = _loadFixture("test/fixtures/arity_8_2/");
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);
    }

    function test_AcceptsPlonky3Proof_Arities4And2_ZeroBatchCommitPow() public {
        Fixture memory f = _loadFixture("test/fixtures/arity_4_2/");
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);
    }

    function test_RejectsMutationInEveryProofSection() public {
        Fixture memory f = _loadFixture("test/fixtures/arity_8_2/");

        // 1. Wrong transcript state
        vm.expectRevert();
        f.verifier.verifyOpening(bytes32(uint256(f.transcriptState) ^ 1), f.commitments, f.claims, f.proof);

        // 2. Wrong commitment root
        bytes32[] memory badCom = new bytes32[](f.commitments.length);
        for (uint256 i = 0; i < f.commitments.length; ++i) {
            badCom[i] = f.commitments[i];
        }
        badCom[0] = bytes32(uint256(badCom[0]) ^ 1);
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, badCom, f.claims, f.proof);

        // 3. Mutated claimed OOD evaluation
        bytes memory badClaims = bytes.concat(f.claims);
        badClaims[20] = bytes1(uint8(badClaims[20]) ^ 1);
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, f.commitments, badClaims, f.proof);

        // 4. Non-canonical `x + p` in claims
        vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
        f.verifier.verifyOpening(f.transcriptState, f.commitments, _addModLE(f.claims, 0), f.proof);

        // 5. Flip one byte in every single proof section
        uint256[7] memory probeOffsets = [
            f.secRandom[0],
            f.secBatchPow[0],
            f.secCommitPhase[0],
            f.secFinalPoly[0],
            f.secQueryPow[0],
            f.secInputOpenings[0],
            f.secFriOpenings[0]
        ];
        for (uint256 i = 0; i < probeOffsets.length; ++i) {
            bytes memory badProof = bytes.concat(f.proof);
            uint256 off = probeOffsets[i];
            badProof[off] = bytes1(uint8(badProof[off]) ^ 1);
            vm.expectRevert();
            f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, badProof);
        }

        // 6. Flip a Merkle sibling byte at the very end of the proof
        bytes memory badSib = bytes.concat(f.proof);
        badSib[badSib.length - 1] = bytes1(uint8(badSib[badSib.length - 1]) ^ 0x80);
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, badSib);

        // 7. Non-canonical `x + p` across field-bearing proof sections (including PoW witnesses)
        uint256[6] memory ncOffsets = [
            f.secRandom[0],
            f.secBatchPow[0],
            f.secFinalPoly[0],
            f.secQueryPow[0],
            f.secInputOpenings[0],
            f.secFriOpenings[0]
        ];
        for (uint256 i = 0; i < ncOffsets.length; ++i) {
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, _addModLE(f.proof, ncOffsets[i]));
        }

        // 8. Trailing byte and truncated proof must both revert
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, bytes.concat(f.proof, hex"00"));

        bytes memory shortProof = new bytes(f.proof.length - 1);
        for (uint256 i = 0; i < shortProof.length; ++i) {
            shortProof[i] = f.proof[i];
        }
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, shortProof);
    }

    function test_RejectsNonZeroPowWitnessWhenBudgetIsZero() public {
        Fixture memory f = _loadFixture("test/fixtures/arity_4_2/");
        // batch_pow_bits == 0: setting batch witness to 1 must revert even though 1 < P.
        bytes memory badProof = bytes.concat(f.proof);
        badProof[f.secBatchPow[0]] = 0x01;
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, badProof);
    }

    /// @notice Setting a claimed opening point `z_p` equal to a queried LDE point `x_q` triggers
    ///         `D_p(x_q) == 0` in `_computeReducedOpenings` and must revert with `InvalidProof()`.
    function test_RejectsClaimPointEqualToQueriedLdePoint() public {
        string memory json = vm.readFile("test/fixtures/arity_4_2/fixture.json");
        Fixture memory f = _loadFixture("test/fixtures/arity_4_2/");

        // Replay the transcript of `arity_4_2` (1 batch, 2 points, 12 public cols, 0 batch/commit PoW)
        // to recover `indices[0]` and its coset evaluation point `x_0 = 3 * g_11^rev(indices[0])`.
        // `openZ` is not absorbed into the sponge, so overwriting `claims[0..20]` preserves all queries
        // and Merkle openings and reaches the `D_p(x) == 0` guard directly.
        bytes memory pcsSeed = json.readBytes(".config.pcs_seed");
        bytes memory friSeed = json.readBytes(".config.fri_seed");
        KeccakSponge.State memory sp = KeccakSponge.init(f.transcriptState, 2048);
        KeccakSponge.observeBytes(sp, pcsSeed);
        // Point 0: claims[20..260], proof[0..100]; Point 1: claims[280..520], proof[100..200].
        KeccakSponge.observeBytes(sp, _slice(f.claims, 20, 240));
        KeccakSponge.observeBytes(sp, _slice(f.proof, 0, 100));
        KeccakSponge.observeBytes(sp, _slice(f.claims, 280, 240));
        KeccakSponge.observeBytes(sp, _slice(f.proof, 100, 100));
        KeccakSponge.sampleEF5(sp); // alpha
        KeccakSponge.observeBytes(sp, friSeed);
        uint256 cur = f.secCommitPhase[0];
        for (uint256 r = 0; r < 4; ++r) {
            KeccakSponge.observeBytes(sp, _slice(f.proof, cur, 32));
            cur += 36; // 32-byte root + 4-byte zero commit PoW
            KeccakSponge.sampleEF5(sp); // beta_r
        }
        KeccakSponge.observeBytes(sp, _slice(f.proof, f.secFinalPoly[0], f.secFinalPoly[1] - f.secFinalPoly[0]));
        // Query PoW (8 bits): squeeze 1 byte, absorb 4-byte witness, check low 8 bits == 0.
        KeccakSponge.sampleByte(sp);
        KeccakSponge.observeBytes(sp, _slice(f.proof, f.secQueryPow[0], 4));
        assertEq(KeccakSponge.sampleBits(sp, 8), 0);

        uint256 idx0 = KeccakSponge.sampleBits(sp, 11);
        uint256 g11 = KoalaBear5.powBase(0x6ac49f88, 1 << 13); // g_24^(2^13) = g_11
        uint256 x0 =
            mulmod(KoalaBear5.GENERATOR, KoalaBear5.powBase(g11, KoalaBear5.reverseBits(idx0, 11)), KoalaBear5.P);

        // Overwrite `openZ[0]` (`claims[0..20]`) with base-field `x0` in little-endian Montgomery form.
        // Write into a scratch buffer first because `storeMontLE` writes a 32-byte word.
        bytes memory x0Buf = new bytes(32);
        uint256 x0Ptr;
        assembly ("memory-safe") {
            x0Ptr := add(x0Buf, 32)
        }
        KoalaBear5.storeMontLE(x0Ptr, EF5.wrap(x0));
        bytes memory badClaims = bytes.concat(f.claims);
        for (uint256 i = 0; i < 20; ++i) {
            badClaims[i] = x0Buf[i];
        }

        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        f.verifier.verifyOpening(f.transcriptState, f.commitments, badClaims, f.proof);
    }

    /// @notice Verifies a multi-matrix commitment grouping mixed widths (`[1, 7, 3]`) and mixed
    ///         opening counts (`[1, 2, 1]`) under a single Merkle root (`matricesPerCommitment = [3]`).
    function test_AcceptsMixedWidthGroupedCommitment() public {
        Fixture memory f = _loadFixture("test/fixtures/grouped_mixed/");
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);

        // Wrong commitment count (0 or 2 instead of 1) must revert with InvalidProof().
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        f.verifier.verifyOpening(f.transcriptState, new bytes32[](0), f.claims, f.proof);
        bytes32[] memory two = new bytes32[](2);
        two[0] = f.commitments[0];
        two[1] = f.commitments[0];
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        f.verifier.verifyOpening(f.transcriptState, two, f.claims, f.proof);
    }

    /// @notice Verifies `HidingFriCore` constructor rejects invalid `matricesPerCommitment` and PoW > 30.
    function test_RejectsInvalidConfigsAndPowOver30() public {
        string memory json = vm.readFile("test/fixtures/arity_8_2/fixture.json");
        HidingFriCore.Config memory cfg = _config(json);

        // Empty matricesPerCommitment.
        cfg.matricesPerCommitment = new uint256[](0);
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);

        // Zero entry inside matricesPerCommitment.
        uint256[] memory withZero = new uint256[](3);
        withZero[0] = 1;
        withZero[1] = 0;
        withZero[2] = 1;
        cfg.matricesPerCommitment = withZero;
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);

        // Sum != numBatches (here 1 != 2 and 3 != 2).
        uint256[] memory wrongSum = new uint256[](1);
        wrongSum[0] = 1;
        cfg.matricesPerCommitment = wrongSum;
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);
        wrongSum[0] = 3;
        cfg.matricesPerCommitment = wrongSum;
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);

        // More commitments than matrices (`nCommits > nBatches`).
        uint256[] memory tooMany = new uint256[](3);
        tooMany[0] = 1;
        tooMany[1] = 1;
        tooMany[2] = 1;
        cfg.matricesPerCommitment = tooMany;
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);

        // Restore valid groups, then test PoW > 30 at all three FRI sites.
        cfg = _config(json);
        cfg.batchPowBits = 31;
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);
        cfg.batchPowBits = 8;

        cfg.commitPowBits = 31;
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);
        cfg.commitPowBits = 8;

        cfg.queryPowBits = 31;
        vm.expectRevert(IPcsVerifier.InvalidProof.selector);
        new HidingFriVerifier(cfg);
    }

    function _slice(bytes memory data, uint256 start, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            out[i] = data[start + i];
        }
    }
}
