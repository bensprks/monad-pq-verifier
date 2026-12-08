// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {HidingFriVerifier} from "../src/pcs/HidingFriVerifier.sol";

/// @title HidingFriVerifierTest
/// @notice End-to-end differential tests verifying real Plonky3 `HidingFriPcs` and salted
///         `TwoAdicFriPcs` (LeanZK layout) openings (`KoalaBear^5`, native Keccak-256) on-chain and
///         asserting 100% rejection under structured adversarial mutations (every proof section,
///         non-canonical `x + p`, non-canonical PoW witnesses, wrong roots/claims, trailing/truncated
///         calldata, a proof checked under the other layout).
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

    function _config(string memory json) private pure returns (HidingFriVerifier.Config memory) {
        return HidingFriVerifier.Config({
            randomCodewords: json.readUint(".config.random_codewords"),
            traceDoubling: json.readBool(".config.trace_doubling"),
            digestBytes: json.readUint(".config.digest_bytes"),
            logTraceHeight: json.readUint(".config.log_trace_height"),
            logBlowup: json.readUint(".config.log_blowup"),
            logFinalPolyLen: json.readUint(".config.log_final_poly_len"),
            numQueries: json.readUint(".config.num_queries"),
            batchPowBits: json.readUint(".config.batch_pow_bits"),
            commitPowBits: json.readUint(".config.commit_pow_bits"),
            queryPowBits: json.readUint(".config.query_pow_bits"),
            publicWidths: json.readUintArray(".config.public_widths"),
            numPoints: json.readUintArray(".config.num_points"),
            logArities: json.readUintArray(".config.log_arities"),
            pcsSeed: json.readBytes(".config.pcs_seed"),
            friSeed: json.readBytes(".config.fri_seed")
        });
    }

    function _loadFixture(string memory path) private returns (Fixture memory f) {
        string memory json = vm.readFile(path);

        f.verifier = new HidingFriVerifier(_config(json));
        f.transcriptState = json.readBytes32(".transcript_state");
        f.commitments = json.readBytes32Array(".commitments");
        f.claims = json.readBytes(".claims");
        f.proof = json.readBytes(".proof");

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
        Fixture memory f = _loadFixture("test/fixtures/arity_8_2/fixture.json");
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);
    }

    function test_AcceptsPlonky3Proof_Arities4And2_ZeroBatchCommitPow() public {
        Fixture memory f = _loadFixture("test/fixtures/arity_4_2/fixture.json");
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);
    }

    function test_AcceptsLeanProof_Arities8And2_ThreeBatches_AllPow() public {
        Fixture memory f = _loadFixture("test/fixtures/lean_8_2/fixture.json");
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);
    }

    function test_AcceptsLeanProof_TruncatedDigests() public {
        Fixture memory f = _loadFixture("test/fixtures/lean_8_2_d25/fixture.json");
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);
    }

    function test_RejectsMutationInEveryProofSection() public {
        _assertRejectsMutations("test/fixtures/arity_8_2/fixture.json");
    }

    function test_RejectsMutationInEveryProofSection_Lean() public {
        _assertRejectsMutations("test/fixtures/lean_8_2/fixture.json");
    }

    function test_RejectsMutationInEveryProofSection_TruncatedDigests() public {
        _assertRejectsMutations("test/fixtures/lean_8_2_d25/fixture.json");
    }

    /// A 25-byte-digest opening checked by a verifier pinned to 32-byte digests, and the reverse,
    /// must both fail; so must a commitment whose padding bytes are not zero.
    function test_RejectsProofUnderTheOtherDigestLength() public {
        string memory json = vm.readFile("test/fixtures/lean_8_2_d25/fixture.json");
        Fixture memory f = _loadFixture("test/fixtures/lean_8_2_d25/fixture.json");
        HidingFriVerifier.Config memory cfg = _config(json);
        cfg.digestBytes = 32;
        HidingFriVerifier full = new HidingFriVerifier(cfg);
        vm.expectRevert();
        full.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);

        bytes32[] memory padded = f.commitments;
        padded[0] = padded[0] | bytes32(uint256(1));
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, padded, f.claims, f.proof);

        json = vm.readFile("test/fixtures/lean_8_2/fixture.json");
        Fixture memory g = _loadFixture("test/fixtures/lean_8_2/fixture.json");
        cfg = _config(json);
        cfg.digestBytes = 25;
        HidingFriVerifier short_ = new HidingFriVerifier(cfg);
        vm.expectRevert();
        short_.verifyOpening(g.transcriptState, g.commitments, g.claims, g.proof);
    }

    function test_RejectsDigestLengthOutsideRange() public {
        HidingFriVerifier.Config memory cfg = _config(vm.readFile("test/fixtures/lean_8_2_d25/fixture.json"));
        cfg.digestBytes = 24;
        vm.expectRevert();
        new HidingFriVerifier(cfg);
        cfg.digestBytes = 33;
        vm.expectRevert();
        new HidingFriVerifier(cfg);
    }

    /// A lean opening checked by a verifier pinned to the hiding layout (same batches and FRI
    /// parameters, random codewords and doubled domain), and the reverse, must both fail.
    function test_RejectsProofUnderTheOtherLayout() public {
        string memory json = vm.readFile("test/fixtures/lean_8_2/fixture.json");
        Fixture memory f = _loadFixture("test/fixtures/lean_8_2/fixture.json");
        HidingFriVerifier.Config memory cfg = _config(json);
        cfg.randomCodewords = 5;
        cfg.traceDoubling = true;
        cfg.logTraceHeight -= 1; // same LDE height, so only the layout differs
        HidingFriVerifier hiding = new HidingFriVerifier(cfg);
        vm.expectRevert();
        hiding.verifyOpening(f.transcriptState, f.commitments, f.claims, f.proof);

        json = vm.readFile("test/fixtures/arity_8_2/fixture.json");
        Fixture memory h = _loadFixture("test/fixtures/arity_8_2/fixture.json");
        cfg = _config(json);
        cfg.randomCodewords = 0;
        cfg.traceDoubling = false;
        cfg.logTraceHeight += 1;
        HidingFriVerifier lean = new HidingFriVerifier(cfg);
        vm.expectRevert();
        lean.verifyOpening(h.transcriptState, h.commitments, h.claims, h.proof);
    }

    function _assertRejectsMutations(string memory path) private {
        Fixture memory f = _loadFixture(path);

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
        Fixture memory f = _loadFixture("test/fixtures/arity_4_2/fixture.json");
        // batch_pow_bits == 0: setting batch witness to 1 must revert even though 1 < P.
        bytes memory badProof = bytes.concat(f.proof);
        badProof[f.secBatchPow[0]] = 0x01;
        vm.expectRevert();
        f.verifier.verifyOpening(f.transcriptState, f.commitments, f.claims, badProof);
    }
}
