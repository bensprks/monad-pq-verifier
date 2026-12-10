// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IPcsVerifier} from "../src/interfaces/IPcsVerifier.sol";
import {KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {HidingFriCore} from "../src/pcs/HidingFriCore.sol";
import {HidingFriVerifier} from "../src/pcs/HidingFriVerifier.sol";
import {HidingFriVerifierRef} from "./reference/HidingFriVerifierRef.sol";

/// @title HidingFriVerifierDiffTest
/// @notice Differential fuzz test: the optimized verifier and the pre-optimization reference
///         (`test/reference/`) must make the same accept/reject decision on the Plonky3 fixtures and on
///         random byte flips, little-endian `x + p` re-encodings and field-element replacements anywhere in
///         the proof, claims, commitments and transcript state.
contract HidingFriVerifierDiffTest is Test {
    using stdJson for string;

    struct Pair {
        IPcsVerifier opt;
        IPcsVerifier ref;
        bytes32 ts;
        bytes32[] com;
        bytes claims;
        bytes proof;
    }

    Pair[3] private fx;

    function setUp() public {
        _load(0, "test/fixtures/arity_8_2/fixture.json");
        _load(1, "test/fixtures/arity_4_2/fixture.json");
        // Three matrices opened at {zeta, zeta', zeta}, {zeta * g, zeta'} and {zeta}: shared, distinct and repeated
        // points, against the reference's one-term-per-(matrix, point) reduced opening.
        _load(2, "test/fixtures/mixed_points/fixture.json");
    }

    function _load(uint256 k, string memory path) private {
        string memory json = vm.readFile(path);
        fx[k].opt = new HidingFriVerifier(
            HidingFriCore.Config({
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
            })
        );
        fx[k].ref = new HidingFriVerifierRef(
            HidingFriVerifierRef.Config({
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
            })
        );
        fx[k].ts = json.readBytes32(".transcript_state");
        fx[k].com = json.readBytes32Array(".commitments");
        fx[k].claims = _fixtureBytes(json, path, "claims");
        fx[k].proof = _fixtureBytes(json, path, "proof");
    }

    /// @dev `key` (`claims` or `proof`) from the fixture JSON, or from `<key>.bin` next to it for raw-binary fixtures.
    function _fixtureBytes(string memory json, string memory path, string memory key)
        private
        view
        returns (bytes memory)
    {
        if (vm.keyExistsJson(json, string.concat(".", key))) return json.readBytes(string.concat(".", key));
        return vm.readFileBinary(vm.replace(path, "fixture.json", string.concat(key, ".bin")));
    }

    function _decide(Pair memory p, bytes32 ts, bytes32[] memory com, bytes memory claims, bytes memory proof)
        private
        view
        returns (bool okOpt)
    {
        bytes memory call = abi.encodeCall(IPcsVerifier.verifyOpening, (ts, com, claims, proof));
        bytes memory retOpt;
        bytes memory retRef;
        (okOpt, retOpt) = address(p.opt).staticcall(call);
        (bool okRef, bytes memory refRet) = address(p.ref).staticcall(call);
        retRef = refRet;
        assertEq(okOpt, okRef, "optimized and reference verifiers disagree");
        if (!okOpt) assertEq(retOpt, retRef, "revert selectors disagree");
    }

    function _replace4(bytes memory buf, uint256 off, uint32 le) private pure returns (bytes memory out) {
        out = bytes.concat(buf);
        for (uint256 t = 0; t < 4; ++t) {
            out[off + t] = bytes1(uint8(le >> (8 * t)));
        }
    }

    function _le4(bytes memory buf, uint256 off) private pure returns (uint32 v) {
        for (uint256 t = 0; t < 4; ++t) {
            v |= uint32(uint8(buf[off + t])) << uint32(8 * t);
        }
    }

    function test_AllAcceptFixtures() public view {
        for (uint256 k = 0; k < 3; ++k) {
            Pair memory p = fx[k];
            assertTrue(_decide(p, p.ts, p.com, p.claims, p.proof));
        }
    }

    /// forge-config: default.fuzz.runs = 256
    function testFuzz_AgreeOnByteFlip(uint8 which, uint8 target, uint256 pos, uint8 mask) public view {
        Pair memory p = fx[which % 3];
        mask = mask == 0 ? 1 : mask;
        target %= 4;
        bytes32 ts = p.ts;
        bytes32[] memory com = new bytes32[](p.com.length);
        for (uint256 i = 0; i < com.length; ++i) {
            com[i] = p.com[i];
        }
        bytes memory claims = bytes.concat(p.claims);
        bytes memory proof = bytes.concat(p.proof);
        if (target == 0) {
            pos %= proof.length;
            proof[pos] = bytes1(uint8(proof[pos]) ^ mask);
        } else if (target == 1) {
            pos %= claims.length;
            claims[pos] = bytes1(uint8(claims[pos]) ^ mask);
        } else if (target == 2) {
            com[pos % com.length] = bytes32(uint256(com[pos % com.length]) ^ (uint256(mask) << (8 * (pos % 32))));
        } else {
            ts = bytes32(uint256(ts) ^ (uint256(mask) << (8 * (pos % 32))));
        }
        assertFalse(_decide(p, ts, com, claims, proof));
    }

    /// @notice `x + p` re-encoding (when it fits in 32 bits) and arbitrary 4-byte replacements at any
    ///         offset of the proof or claims; the decision must match (the replacement may be a no-op).
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_AgreeOnFieldRewrite(uint8 which, bool inClaims, uint256 pos, uint32 v, bool addP) public view {
        Pair memory p = fx[which % 3];
        bytes memory buf = inClaims ? p.claims : p.proof;
        pos %= buf.length - 3;
        uint32 newV = v;
        if (addP) {
            uint256 x = uint256(_le4(buf, pos)) + KoalaBear5.P;
            newV = x < 1 << 32 ? uint32(x) : v;
        }
        bytes memory mutated = _replace4(buf, pos, newV);
        if (inClaims) _decide(p, p.ts, p.com, mutated, p.proof);
        else _decide(p, p.ts, p.com, p.claims, mutated);
    }

    /// @notice Truncations and extensions of the proof by up to 64 bytes.
    /// forge-config: default.fuzz.runs = 128
    function testFuzz_AgreeOnLengthChange(uint8 which, uint256 cut, bool extend) public view {
        Pair memory p = fx[which % 3];
        cut = bound(cut, 1, 64);
        bytes memory proof;
        if (extend) {
            proof = bytes.concat(p.proof, new bytes(cut));
        } else {
            proof = new bytes(p.proof.length - cut);
            for (uint256 i = 0; i < proof.length; ++i) {
                proof[i] = p.proof[i];
            }
        }
        assertFalse(_decide(p, p.ts, p.com, p.claims, proof));
    }
}
