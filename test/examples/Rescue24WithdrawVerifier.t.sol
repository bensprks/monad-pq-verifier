// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {IStarkVerifier} from "../../src/interfaces/IStarkVerifier.sol";
import {UniStarkVerifier} from "../../src/stark/UniStarkVerifier.sol";
import {PublicInputs} from "../../src/stark/PublicInputs.sol";
import {Rescue24PublicInputs} from "../../examples/rescue24-withdraw/src/Rescue24PublicInputs.sol";
import {Rescue24WithdrawVerifier} from "../../examples/rescue24-withdraw/src/Rescue24WithdrawVerifier.sol";
import {Rescue24Withdraw100Verifier} from "../../examples/rescue24-withdraw/src/Rescue24Withdraw100Verifier.sol";
import {Rescue24Withdraw128Verifier} from "../../examples/rescue24-withdraw/src/Rescue24Withdraw128Verifier.sol";
import {Rescue24TestStarkVerifier} from "../stark/generated/Rescue24TestStarkVerifier.sol";

/// @dev Minimal concrete subclass to exercise `Rescue24WithdrawVerifier`'s constructor invariants and helper.
contract Rescue24ConfigProbe is Rescue24WithdrawVerifier {
    constructor(StarkParams memory sp, FriParams memory fp) Rescue24WithdrawVerifier(sp, fp) {}

    function encodeRecipientExt(address recipient) external pure returns (uint32[6] memory) {
        return encodeRecipient(recipient);
    }

    function _starkSeed() internal pure override returns (bytes memory) {
        return new bytes(64);
    }
}

/// @title Rescue24WithdrawVerifierTest
/// @notice Differential and structured mutation tests for `Rescue24WithdrawVerifier` (Athena
///         `RESCUE(p, 24, 8)` true capacity-8 sponge withdrawal circuit with recipient binding).
contract Rescue24WithdrawVerifierTest is Test {
    using stdJson for string;

    string private constant FIXTURE = "test/fixtures/stark/rescue24/";
    uint256 private constant P = KoalaBear5.P;

    address private constant TEST_RECIPIENT_0 = 0x1111111111111111111111111111111111111101;
    address private constant TEST_RECIPIENT_1 = 0x2222222222222222222222222222222222222202;

    Rescue24TestStarkVerifier private verifier;
    Rescue24Withdraw100Verifier private verifier100;
    Rescue24Withdraw128Verifier private verifier128;

    function setUp() public {
        verifier = new Rescue24TestStarkVerifier();
        verifier100 = new Rescue24Withdraw100Verifier();
        verifier128 = new Rescue24Withdraw128Verifier();
    }

    function test_AcceptsPlonky3ProofsAndRecipientEncoding() public view {
        (, uint32[] memory pis0, bytes memory proof0) = _load(FIXTURE);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(FIXTURE, 1);

        assertEq(pis0.length, 32);
        assertEq(pis1.length, 32);

        // Both proofs spend leaves from the same epoch-0 batch root with distinct nullifiers.
        for (uint256 i = 0; i < 8; ++i) {
            assertEq(pis0[i], pis1[i], "shared epoch-0 root");
        }
        bool diffNullifier = false;
        for (uint256 i = 8; i < 16; ++i) {
            if (pis0[i] != pis1[i]) diffNullifier = true;
        }
        assertTrue(diffNullifier, "distinct nullifiers");

        // Recipient binding: 6 x 27-bit little-endian limbs in publicInputs[26..32].
        uint32[6] memory r0 = _encodeRecipient(TEST_RECIPIENT_0);
        uint32[6] memory r1 = _encodeRecipient(TEST_RECIPIENT_1);
        for (uint256 i = 0; i < 6; ++i) {
            assertEq(pis0[26 + i], r0[i], "recipient 0 limb");
            assertEq(pis1[26 + i], r1[i], "recipient 1 limb");
        }

        verifier.verify(pis0, proof0);
        verifier.verify(pis1, proof1);
    }

    function test_ConsumerEncoderMatchesRustProof() public view {
        (, uint32[] memory expected, bytes memory proof) = _load(FIXTURE);
        bytes32[3] memory digests;
        for (uint256 d = 0; d < 3; ++d) {
            for (uint256 lane = 0; lane < 8; ++lane) {
                digests[d] |= bytes32(uint256(expected[8 * d + lane]) << (224 - 32 * lane));
            }
        }
        uint256 amount = uint256(expected[24]) | (uint256(expected[25]) << 30);
        uint32[] memory actual =
            Rescue24PublicInputs.encode(digests[0], digests[1], digests[2], amount, TEST_RECIPIENT_0);
        assertEq(abi.encode(actual), abi.encode(expected));
        verifier.verify(actual, proof);
    }

    function test_ConsumerEncoderRejectsInvalidStatement() public {
        bytes32 bad = bytes32(P << 224);
        vm.expectRevert(PublicInputs.NonCanonicalDigest.selector);
        this.encodeStatement(bad, 0);
        vm.expectRevert(Rescue24PublicInputs.AmountOutOfRange.selector);
        this.encodeStatement(0, Rescue24PublicInputs.MAX_AMOUNT + 1);
    }

    function encodeStatement(bytes32 root, uint256 amount) external pure returns (uint32[] memory) {
        return Rescue24PublicInputs.encode(root, 0, 0, amount, address(type(uint160).max));
    }

    function test_RejectsFrontRunRecipientSubstitution() public {
        (, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
        uint32[6] memory attacker = _encodeRecipient(address(0xdeadbeef));
        uint32[] memory bad = _copy(pis);
        for (uint256 i = 0; i < 6; ++i) {
            bad[26 + i] = attacker[i];
        }
        vm.expectRevert();
        verifier.verify(bad, proof);
    }

    function test_RejectsEveryPublicInputPlusOneAndWrongLengths() public {
        (, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
        for (uint256 i = 0; i < pis.length; ++i) {
            uint32[] memory bad = _copy(pis);
            bad[i] = uint32(addmod(pis[i], 1, P));
            vm.expectRevert();
            verifier.verify(bad, proof);
        }

        uint32[] memory shorter = new uint32[](31);
        for (uint256 i = 0; i < 31; ++i) {
            shorter[i] = pis[i];
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(shorter, proof);

        uint32[] memory longer = new uint32[](33);
        for (uint256 i = 0; i < 32; ++i) {
            longer[i] = pis[i];
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(longer, proof);
    }

    function test_RejectsMutationInEveryProofSection() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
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
        for (uint256 i = 0; i < names.length; ++i) {
            uint256[2] memory sec = _section(json, names[i]);
            assertGt(sec[1], sec[0], names[i]);
            uint256[3] memory offs = [sec[0], (sec[0] + sec[1]) / 2, sec[1] - 1];
            for (uint256 j = 0; j < 3; ++j) {
                bytes memory bad = bytes.concat(proof);
                bad[offs[j]] = bytes1(uint8(bad[offs[j]]) ^ 1);
                vm.expectRevert();
                verifier.verify(pis, bad);
            }
        }
        assertEq(_section(json, "trace_commitment")[0], 0);
        assertEq(_section(json, "pcs_fri_openings")[1], proof.length);
    }

    function test_RejectsNonCanonicalTrailingTruncatedAndCrossProof() public {
        (string memory json, uint32[] memory pis0, bytes memory proof0) = _load(FIXTURE);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(FIXTURE, 1);

        // Non-canonical proof field element (x + P).
        uint256 off = _section(json, "opened_trace_local")[0];
        vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
        verifier.verify(pis0, _addPLE(proof0, off));

        // Non-canonical public input (x + P).
        uint32[] memory badPi = _copy(pis0);
        badPi[26] = uint32(uint256(pis0[26]) + P);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(badPi, proof0);

        // Trailing and truncated calldata.
        vm.expectRevert();
        verifier.verify(pis0, bytes.concat(proof0, hex"00"));

        bytes memory shortProof = new bytes(proof0.length - 1);
        for (uint256 i = 0; i < shortProof.length; ++i) {
            shortProof[i] = proof0[i];
        }
        vm.expectRevert();
        verifier.verify(pis0, shortProof);

        // Cross-proof mismatch.
        vm.expectRevert();
        verifier.verify(pis1, proof0);
        vm.expectRevert();
        verifier.verify(pis0, proof1);
    }

    function test_Production100BitVerifierPinsConfigAndRejectsTestProof() public {
        assertEq(verifier100.logTraceHeight(), 9);
        assertEq(verifier100.traceWidth(), 73);
        assertEq(verifier100.numPublicValues(), 32);
        assertEq(verifier100.numQueries(), 14);
        assertEq(verifier100.logBlowup(), 11);
        assertEq(verifier100.oodPowBits(), 24);
        assertTrue(verifier100.configHash() != bytes32(0));
        assertTrue(verifier100.configHash() != verifier.configHash());

        (, uint32[] memory pis, bytes memory testProof) = _load(FIXTURE);
        vm.expectRevert();
        verifier100.verify(pis, testProof);
    }

    function test_Production128BitQromVerifierPinsConfigAndRejectsTestProof() public {
        assertEq(verifier128.logTraceHeight(), 9);
        assertEq(verifier128.traceWidth(), 73);
        assertEq(verifier128.numPublicValues(), 32);
        assertEq(verifier128.logBlowup(), 11);
        assertEq(verifier128.logFinalPolyLen(), 6);
        assertEq(verifier128.numQueries(), 21);
        assertEq(verifier128.oodPowBits(), 0);
        assertEq(verifier128.batchPowBits(), 24);
        assertEq(verifier128.commitPowBits(), 18);
        assertEq(verifier128.queryPowBits(), 21);
        assertTrue(verifier128.configHash() != bytes32(0));
        assertTrue(verifier128.configHash() != verifier.configHash());
        assertTrue(verifier128.configHash() != verifier100.configHash());

        (, uint32[] memory pis, bytes memory testProof) = _load(FIXTURE);
        vm.expectRevert();
        verifier128.verify(pis, testProof);
    }

    function test_RejectsNonCanonical248BitLeafSaltInInputAndFriOpenings() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
        // Input opening leaf layout for trace matrix (73 public + 5 random = 78 elems = 312 B, then 8 salt elems = 32 B).
        uint256 inOff = _section(json, "pcs_input_openings")[0];
        for (uint256 s = 0; s < 8; ++s) {
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            verifier.verify(pis, _addPLE(proof, inOff + 78 * 4 + s * 4));
        }
        // FRI round 0 opening entry layout (arity 8 -> 7 sibling EF5s = 140 B, then 8 salt elems = 32 B).
        uint256 friOff = _section(json, "pcs_fri_openings")[0];
        for (uint256 s = 0; s < 8; ++s) {
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            verifier.verify(pis, _addPLE(proof, friOff + 7 * 20 + s * 4));
        }
    }

    function test_RejectsWrongRescue24ConstructorShape() public {
        UniStarkVerifier.StarkParams memory sp = UniStarkVerifier.StarkParams({
            logTraceHeight: 9,
            traceWidth: 73,
            numPublicValues: 32,
            logNumQuotientChunks: 3,
            opensNextRow: true,
            oodPowBits: 8,
            airDigest: 0x0df308841fab6b33c110224e44c80a1221f638bbe8b76f7e67c461f7791f5dae
        });
        UniStarkVerifier.FriParams memory fp;
        fp.logBlowup = 2;
        fp.logFinalPolyLen = 5;
        fp.numQueries = 4;
        fp.logArities = new uint256[](3);
        fp.logArities[0] = 2;
        fp.logArities[1] = 2;
        fp.logArities[2] = 1;
        fp.pcsSeed = hex"00";
        fp.friSeed = hex"00";

        // Valid shape deploys cleanly and `encodeRecipient` matches test helper.
        Rescue24ConfigProbe probe = new Rescue24ConfigProbe(sp, fp);
        uint32[6] memory libLimbs = probe.encodeRecipientExt(TEST_RECIPIENT_0);
        uint32[6] memory expLimbs = _encodeRecipient(TEST_RECIPIENT_0);
        for (uint256 i = 0; i < 6; ++i) {
            assertEq(libLimbs[i], expLimbs[i]);
        }

        // Wrong traceWidth.
        sp.traceWidth = 70;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.traceWidth = 73;

        // Wrong numPublicValues.
        sp.numPublicValues = 26;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.numPublicValues = 32;

        // Wrong logNumQuotientChunks.
        sp.logNumQuotientChunks = 2;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.logNumQuotientChunks = 3;

        // Wrong airDigest.
        sp.airDigest = bytes32(uint256(1));
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.airDigest = 0x0df308841fab6b33c110224e44c80a1221f638bbe8b76f7e67c461f7791f5dae;

        // opensNextRow == false.
        sp.opensNextRow = false;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
    }

    // ---------------------------------------------------------------- helpers

    /// @dev Encodes a 160-bit EVM address into 6 x 27-bit little-endian canonical KoalaBear limbs.
    function _encodeRecipient(address recipient) private pure returns (uint32[6] memory limbs) {
        uint256 r = uint256(uint160(recipient));
        uint256 mask = (1 << 27) - 1;
        limbs[0] = uint32(r & mask);
        limbs[1] = uint32((r >> 27) & mask);
        limbs[2] = uint32((r >> 54) & mask);
        limbs[3] = uint32((r >> 81) & mask);
        limbs[4] = uint32((r >> 108) & mask);
        limbs[5] = uint32(r >> 135);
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
