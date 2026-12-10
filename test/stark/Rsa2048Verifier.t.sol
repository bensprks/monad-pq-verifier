// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(unsafe-typecast)
import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {IStarkVerifier} from "../../src/interfaces/IStarkVerifier.sol";
import {Rsa2048ChallengeValues} from "./Rsa2048ChallengeValues.sol";
import {Rsa2048StarkVerifier} from "./generated/Rsa2048StarkVerifier.sol";

/// @dev Exposes the challenge-value hook, so non-canonical public inputs are tested directly.
contract Rsa2048HookProbe is Rsa2048StarkVerifier {
    function challengeValues(uint256[] memory pv, EF5[] memory ch) external pure returns (EF5[] memory) {
        return _challengeValues(pv, ch);
    }
}

/// @title Rsa2048VerifierTest
/// @notice Differential and structured mutation tests for the RSA-2048 test AIR
///         (`prover/src/rsa2048`): Plonky3 proofs of `s^65537 mod N = EM(digest)` for two signatures
///         under a test-only key, with the modulus and the SHA-256 digest public.
contract Rsa2048VerifierTest is Test {
    using stdJson for string;

    string private constant FIXTURE = "test/fixtures/stark/rsa2048/";
    uint256 private constant P = KoalaBear5.P;
    uint256 private constant LIMBS = 187;
    uint256 private constant NUM_PUBLIC = 203;

    Rsa2048StarkVerifier private verifier;

    function setUp() public {
        verifier = new Rsa2048StarkVerifier();
    }

    function test_AcceptsPlonky3Proofs() public {
        (, uint32[] memory pis0, bytes memory proof0) = _loadAt(0);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(1);
        assertEq(pis0.length, NUM_PUBLIC);
        uint256 g = gasleft();
        verifier.verify(pis0, proof0);
        emit log_named_uint("Rsa2048StarkVerifier gas (2 queries, not a production profile)", g - gasleft());
        verifier.verify(pis1, proof1);
        for (uint256 i = 0; i < LIMBS; ++i) {
            assertEq(pis0[i], pis1[i]);
        }
        assertTrue(pis0[LIMBS] != pis1[LIMBS]);
    }

    function test_RejectsEveryPublicInputPlusOneAndWrongLengths() public {
        (, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        for (uint256 i = 0; i < pis.length; ++i) {
            uint32[] memory bad = _copy(pis);
            bad[i] = uint32(addmod(pis[i], 1, P));
            vm.expectRevert();
            verifier.verify(bad, proof);
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(new uint32[](NUM_PUBLIC - 1), proof);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(new uint32[](NUM_PUBLIC + 1), proof);
    }

    function test_RejectsNonCanonicalPublicInputs() public {
        (, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        Rsa2048HookProbe probe = new Rsa2048HookProbe();
        EF5[] memory ch = new EF5[](1);
        ch[0] = EF5.wrap(0x1234567);
        probe.challengeValues(_wide(pis), ch);
        // Modulus limb >= 2^11, top limb outside {2, 3}, even modulus, digest limb >= 2^16.
        _expectHookRevert(probe, pis, ch, 5, pis[5] + 2048);
        _expectHookRevert(probe, pis, ch, LIMBS - 1, 1);
        _expectHookRevert(probe, pis, ch, LIMBS - 1, 4);
        _expectHookRevert(probe, pis, ch, 0, pis[0] ^ 1);
        _expectHookRevert(probe, pis, ch, LIMBS, pis[LIMBS] + 0x10000);
        _expectHookRevert(probe, pis, ch, NUM_PUBLIC - 1, pis[NUM_PUBLIC - 1] + 0x10000);
        vm.expectRevert(Rsa2048ChallengeValues.NonCanonicalPublicInput.selector);
        probe.challengeValues(new uint256[](NUM_PUBLIC - 1), ch);
        uint32[] memory bad = _copy(pis);
        bad[LIMBS] = uint32(uint256(pis[LIMBS]) + P);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(bad, proof);
    }

    function test_RejectsMutationInEveryProofSection() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _loadAt(0);
        string[17] memory names = [
            "trace_commitment",
            "aux_commitment",
            "quotient_commitment",
            "ood_pow",
            "opened_trace_local",
            "opened_trace_next",
            "opened_quotient",
            "opened_random",
            "opened_aux_local",
            "opened_aux_next",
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
        (string memory json, uint32[] memory pis0, bytes memory proof0) = _loadAt(0);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(1);
        uint256 off = _section(json, "opened_aux_local")[0];
        vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
        verifier.verify(pis0, _addPLE(proof0, off));
        vm.expectRevert();
        verifier.verify(pis0, bytes.concat(proof0, hex"00"));
        bytes memory shortProof = new bytes(proof0.length - 1);
        for (uint256 i = 0; i < shortProof.length; ++i) {
            shortProof[i] = proof0[i];
        }
        vm.expectRevert();
        verifier.verify(pis0, shortProof);
        vm.expectRevert();
        verifier.verify(pis0, proof1);
        vm.expectRevert();
        verifier.verify(pis1, proof0);
    }

    // ---------------------------------------------------------------- helpers

    function _expectHookRevert(Rsa2048HookProbe probe, uint32[] memory pis, EF5[] memory ch, uint256 i, uint256 v)
        private
    {
        uint256[] memory bad = _wide(pis);
        bad[i] = v;
        vm.expectRevert(Rsa2048ChallengeValues.NonCanonicalPublicInput.selector);
        probe.challengeValues(bad, ch);
    }

    function _wide(uint32[] memory a) private pure returns (uint256[] memory b) {
        b = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; ++i) {
            b[i] = a[i];
        }
    }

    /// @dev Proof `i` of the fixture: raw `proofs[i].file` next to the metadata-only `fixture.json`.
    function _loadAt(uint256 i) private view returns (string memory json, uint32[] memory pis, bytes memory proof) {
        json = vm.readFile(string.concat(FIXTURE, "fixture.json"));
        string memory key = string.concat(".proofs[", vm.toString(i), "]");
        uint256[] memory raw = json.readUintArray(string.concat(key, ".public_inputs"));
        pis = new uint32[](raw.length);
        for (uint256 k = 0; k < raw.length; ++k) {
            pis[k] = uint32(raw[k]);
        }
        proof = vm.readFileBinary(string.concat(FIXTURE, json.readString(string.concat(key, ".file"))));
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
