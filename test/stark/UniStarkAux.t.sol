// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(unsafe-typecast)
import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IStarkVerifier} from "../../src/interfaces/IStarkVerifier.sol";
import {UniStarkVerifier} from "../../src/stark/UniStarkVerifier.sol";
import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {LogupStarkVerifier} from "./generated/LogupStarkVerifier.sol";
import {BignumStarkVerifier} from "./generated/BignumStarkVerifier.sol";
import {BignumProgramStarkVerifier} from "./generated/BignumProgramStarkVerifier.sol";
import {BignumChallengeValues} from "./BignumChallengeValues.sol";
import {FibonacciStarkVerifier} from "./generated/FibonacciStarkVerifier.sol";

/// @dev The bignum verifier with a hook that returns `N(gamma) + 1`.
contract WrongValueBignum is BignumStarkVerifier {
    using KoalaBear5 for EF5;

    function _challengeValues(uint256[] memory pv, EF5[] memory ch) internal pure override returns (EF5[] memory v) {
        v = super._challengeValues(pv, ch);
        v[0] = v[0].add(KoalaBear5.ONE);
    }
}

/// @dev The bignum verifier with a hook that returns the wrong number of values.
contract WrongLengthBignum is BignumStarkVerifier {
    function _challengeValues(uint256[] memory, EF5[] memory) internal pure override returns (EF5[] memory) {
        return new EF5[](2);
    }
}

/// @dev The bignum verifier with a hook that returns `N(gamma)` with `P` added to lane 0: the same
///      field element, non-canonically encoded.
contract LaneOverflowBignum is BignumStarkVerifier {
    function _challengeValues(uint256[] memory pv, EF5[] memory ch) internal pure override returns (EF5[] memory v) {
        v = super._challengeValues(pv, ch);
        v[0] = EF5.wrap(EF5.unwrap(v[0]) + KoalaBear5.P);
    }
}

/// @dev The bignum verifier with a hook that sets a bit above the five packed lanes.
contract StrayBitsBignum is BignumStarkVerifier {
    function _challengeValues(uint256[] memory pv, EF5[] memory ch) internal pure override returns (EF5[] memory v) {
        v = super._challengeValues(pv, ch);
        v[0] = EF5.wrap(EF5.unwrap(v[0]) | (1 << 255));
    }
}

/// @dev Exposes the bignum challenge-value hook, so its public-input checks are tested directly.
contract BignumHookProbe is BignumStarkVerifier {
    function challengeValues(uint256[] memory pv, EF5[] memory ch) external pure returns (EF5[] memory) {
        return _challengeValues(pv, ch);
    }
}

/// @dev Minimal verifier with a fixed aux shape, for constructor checks.
abstract contract AuxProbe is UniStarkVerifier {
    constructor(StarkParams memory sp, FriParams memory fp) UniStarkVerifier(sp, fp) {}

    function _starkSeed() internal pure override returns (bytes memory) {
        return new bytes(64);
    }

    function _evalConstraints(ConstraintInputs memory) internal pure override returns (EF5) {
        return KoalaBear5.ZERO;
    }
}

contract AuxProbeOk is AuxProbe {
    constructor(StarkParams memory sp, FriParams memory fp) AuxProbe(sp, fp) {}

    function _auxParams() internal pure override returns (AuxParams memory) {
        return AuxParams({numChallenges: 2, width: 1, numChallengeValues: 1});
    }
}

contract AuxProbeChallengesOnly is AuxProbe {
    constructor(StarkParams memory sp, FriParams memory fp) AuxProbe(sp, fp) {}

    function _auxParams() internal pure override returns (AuxParams memory) {
        return AuxParams({numChallenges: 1, width: 0, numChallengeValues: 0});
    }
}

contract AuxProbeWidthOnly is AuxProbe {
    constructor(StarkParams memory sp, FriParams memory fp) AuxProbe(sp, fp) {}

    function _auxParams() internal pure override returns (AuxParams memory) {
        return AuxParams({numChallenges: 0, width: 1, numChallengeValues: 0});
    }
}

contract AuxProbeValuesOnly is AuxProbe {
    constructor(StarkParams memory sp, FriParams memory fp) AuxProbe(sp, fp) {}

    function _auxParams() internal pure override returns (AuxParams memory) {
        return AuxParams({numChallenges: 0, width: 0, numChallengeValues: 1});
    }
}

contract AuxProbeTooManyChallenges is AuxProbe {
    constructor(StarkParams memory sp, FriParams memory fp) AuxProbe(sp, fp) {}

    function _auxParams() internal pure override returns (AuxParams memory) {
        return AuxParams({numChallenges: 9, width: 1, numChallengeValues: 0});
    }
}

contract AuxProbeTooWide is AuxProbe {
    constructor(StarkParams memory sp, FriParams memory fp) AuxProbe(sp, fp) {}

    function _auxParams() internal pure override returns (AuxParams memory) {
        return AuxParams({numChallenges: 1, width: 65, numChallengeValues: 0});
    }
}

contract AuxProbeTooManyValues is AuxProbe {
    constructor(StarkParams memory sp, FriParams memory fp) AuxProbe(sp, fp) {}

    function _auxParams() internal pure override returns (AuxParams memory) {
        return AuxParams({numChallenges: 1, width: 1, numChallengeValues: 65});
    }
}

/// @title UniStarkAuxTest
/// @notice Differential and structured-rejection tests of the challenge (aux) phase against proofs of
///         the `monad-pq-zk/uni-stark-aux` prover (`prover/src/aux_stark`): a LogUp lookup into a
///         period-256 table, and a bignum identity at a challenge against a hook-computed `N(gamma)`.
///         Proofs are raw `proof_{i}.bin` files next to a metadata-only `fixture.json`.
contract UniStarkAuxTest is Test {
    using stdJson for string;

    string private constant LOGUP = "test/fixtures/stark/logup/";
    string private constant BIGNUM = "test/fixtures/stark/bignum/";
    uint256 private constant P = KoalaBear5.P;

    IStarkVerifier private logup;
    IStarkVerifier private bignum;
    IStarkVerifier private bignumProgram;

    function setUp() public {
        logup = new LogupStarkVerifier();
        bignum = new BignumStarkVerifier();
        bignumProgram = new BignumProgramStarkVerifier();
    }

    // ---------------------------------------------------------------- acceptance

    function test_AcceptsAuxProofs_Logup() public view {
        _acceptAll(logup, LOGUP);
        UniStarkVerifier v = UniStarkVerifier(address(logup));
        assertEq(v.numAuxChallenges(), 2);
        assertEq(v.auxWidth(), 1);
        assertEq(v.numChallengeValues(), 0);
    }

    function test_AcceptsAuxProofs_Bignum() public view {
        _acceptAll(bignum, BIGNUM);
        UniStarkVerifier v = UniStarkVerifier(address(bignum));
        assertEq(v.numAuxChallenges(), 1);
        assertEq(v.auxWidth(), 4);
        assertEq(v.numChallengeValues(), 1);
    }

    /// @dev The same AIR with its constraints run as `ConstraintProgram` bytecode (aux, challenge and
    ///      challenge-value loads included).
    function test_AcceptsAuxProofs_BignumProgram() public view {
        _acceptAll(bignumProgram, BIGNUM);
    }

    function test_ReportsGas() public {
        _reportGas(logup, LOGUP, "Logup");
        _reportGas(bignum, BIGNUM, "Bignum");
        _reportGas(bignumProgram, BIGNUM, "BignumProgram");
    }

    // ---------------------------------------------------------------- rejection

    function test_RejectsMutationInEveryProofSection_Logup() public {
        _rejectSectionMutations(logup, LOGUP);
    }

    function test_RejectsMutationInEveryProofSection_Bignum() public {
        _rejectSectionMutations(bignum, BIGNUM);
    }

    function test_RejectsMutationInEveryProofSection_BignumProgram() public {
        _rejectSectionMutations(bignumProgram, BIGNUM);
    }

    function test_RejectsNonCanonicalAuxOpenings() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(BIGNUM, 0);
        string[3] memory names = ["opened_aux_local", "opened_aux_next", "ood_pow"];
        for (uint256 i = 0; i < names.length; ++i) {
            uint256[2] memory sec = _section(json, names[i]);
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            bignum.verify(pis, _addPLE(proof, sec[0]));
            if (sec[1] - sec[0] > 4) {
                vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
                bignum.verify(pis, _addPLE(proof, sec[1] - 4));
            }
        }
    }

    /// @dev Every limb of `N` is bound by the transcript and enters the constraints only through
    ///      `_challengeValues` (`test_RejectsWrongChallengeValues` isolates the hook).
    function test_RejectsWrongPublicInputs_Bignum() public {
        (, uint32[] memory pis, bytes memory proof) = _load(BIGNUM, 0);
        for (uint256 i = 0; i < pis.length; ++i) {
            uint32[] memory bad = _copy(pis);
            bad[i] = uint32(addmod(pis[i], 1, P));
            vm.expectRevert();
            bignum.verify(bad, proof);
        }
        uint32[] memory nonCanonical = _copy(pis);
        nonCanonical[0] = uint32(uint256(pis[0]) + P);
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        bignum.verify(nonCanonical, proof);
    }

    function test_RejectsWrongChallengeValues() public {
        (, uint32[] memory pis, bytes memory proof) = _load(BIGNUM, 0);
        IStarkVerifier wrongValue = new WrongValueBignum();
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        wrongValue.verify(pis, proof);
        IStarkVerifier wrongLength = new WrongLengthBignum();
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        wrongLength.verify(pis, proof);
    }

    function test_RejectsNonCanonicalChallengeValues() public {
        (, uint32[] memory pis, bytes memory proof) = _load(BIGNUM, 0);
        IStarkVerifier laneOverflow = new LaneOverflowBignum();
        vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
        laneOverflow.verify(pis, proof);
        IStarkVerifier strayBits = new StrayBitsBignum();
        vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
        strayBits.verify(pis, proof);
    }

    function test_BignumHookRejectsLimbsOf2To11OrMore() public {
        BignumHookProbe probe = new BignumHookProbe();
        uint256[] memory pv = new uint256[](16);
        EF5[] memory ch = new EF5[](1);
        ch[0] = KoalaBear5.ONE;
        pv[15] = (1 << 11) - 1;
        assertEq(EF5.unwrap(probe.challengeValues(pv, ch)[0]), (1 << 11) - 1);
        for (uint256 j = 0; j < 16; ++j) {
            pv[j] = 1 << 11;
            vm.expectRevert(BignumChallengeValues.NonCanonicalPublicInput.selector);
            probe.challengeValues(pv, ch);
            pv[j] = 0;
        }
    }

    function test_RejectsProofForAnotherStatement() public {
        (, uint32[] memory pis0, bytes memory proof0) = _load(BIGNUM, 0);
        (, uint32[] memory pis1, bytes memory proof1) = _load(BIGNUM, 1);
        vm.expectRevert();
        bignum.verify(pis1, proof0);
        vm.expectRevert();
        bignum.verify(pis0, proof1);
    }

    function test_RejectsTrailingAndTruncatedCalldata() public {
        (, uint32[] memory pis, bytes memory proof) = _load(LOGUP, 0);
        vm.expectRevert();
        logup.verify(pis, bytes.concat(proof, hex"00"));
        vm.expectRevert();
        logup.verify(pis, _slice(proof, 0, proof.length - 1));
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        logup.verify(pis, new bytes(99));
    }

    /// @dev Aux proofs and no-aux proofs are not interchangeable, nor are aux proofs across AIRs.
    function test_RejectsProofsForOtherConfigurations() public {
        IStarkVerifier fib = new FibonacciStarkVerifier();
        (, uint32[] memory lPis, bytes memory lProof) = _load(LOGUP, 0);
        (, uint32[] memory bPis, bytes memory bProof) = _load(BIGNUM, 0);
        (, uint32[] memory fPis, bytes memory fProof) = _load("test/fixtures/stark/fib/", 0);

        vm.expectRevert();
        fib.verify(lPis, lProof);
        vm.expectRevert();
        logup.verify(fPis, fProof);
        vm.expectRevert();
        logup.verify(lPis, fProof);
        vm.expectRevert();
        bignum.verify(bPis, lProof);
        vm.expectRevert();
        logup.verify(lPis, bProof);
    }

    /// @dev Dropping the aux root (shifting everything after it) must not be accepted as a shorter header.
    function test_RejectsMissingAuxRoot() public {
        (, uint32[] memory pis, bytes memory proof) = _load(LOGUP, 0);
        bytes memory noAux = bytes.concat(_slice(proof, 0, 64), _slice(proof, 96, proof.length));
        vm.expectRevert();
        logup.verify(pis, noAux);
    }

    function test_ConfigHashesBindTheAuxPhase() public {
        IStarkVerifier fib = new FibonacciStarkVerifier();
        bytes32 a = logup.configHash();
        bytes32 b = bignum.configHash();
        bytes32 c = fib.configHash();
        assertTrue(a != b && a != c && b != c);
        AuxProbeOk probe = new AuxProbeOk(_probeStarkParams(), _probeFriParams());
        assertEq(probe.auxWidth(), 1);
    }

    function test_RejectsInvalidAuxConfigurations() public {
        UniStarkVerifier.StarkParams memory sp = _probeStarkParams();
        UniStarkVerifier.FriParams memory fp = _probeFriParams();
        new AuxProbeOk(sp, fp);

        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new AuxProbeChallengesOnly(sp, fp);
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new AuxProbeWidthOnly(sp, fp);
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new AuxProbeValuesOnly(sp, fp);
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new AuxProbeTooManyChallenges(sp, fp);
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new AuxProbeTooWide(sp, fp);
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new AuxProbeTooManyValues(sp, fp);

        // The aux matrix is opened at two points even when the trace is not, so the hiding budget
        // N = 64 >= 2 * (5 * 2 + q) caps q at 22 with an aux phase.
        sp.opensNextRow = false;
        fp.numQueries = 23;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new AuxProbeOk(sp, fp);
        fp.numQueries = 22;
        new AuxProbeOk(sp, fp);
    }

    // ---------------------------------------------------------------- helpers

    function _acceptAll(IStarkVerifier v, string memory dir) private view {
        string memory json = vm.readFile(string.concat(dir, "fixture.json"));
        uint256 n;
        for (;; ++n) {
            string memory key = string.concat(".proofs[", vm.toString(n), "]");
            if (!vm.keyExistsJson(json, key)) break;
            (, uint32[] memory pis, bytes memory proof) = _load(dir, n);
            v.verify(pis, proof);
        }
        assertGt(n, 1);
    }

    function _reportGas(IStarkVerifier v, string memory dir, string memory name) private {
        (, uint32[] memory pis, bytes memory proof) = _load(dir, 0);
        uint256 g = gasleft();
        v.verify(pis, proof);
        uint256 total = g - gasleft();
        emit log_named_string("air", name);
        emit log_named_uint("  proof bytes", proof.length);
        emit log_named_uint("  verify gas (execution, foundry)", total);
    }

    function _rejectSectionMutations(IStarkVerifier v, string memory dir) private {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(dir, 0);
        string[17] memory names = [
            "trace_commitment",
            "quotient_commitment",
            "aux_commitment",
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
        bool opensNext = json.readBool(".config.opens_next_row");
        for (uint256 i = 0; i < names.length; ++i) {
            if (!opensNext && i == 5) {
                assertFalse(vm.keyExistsJson(json, ".sections.opened_trace_next"), "expected no opened_trace_next");
                continue;
            }
            uint256[2] memory sec = _section(json, names[i]);
            assertGt(sec[1], sec[0], names[i]);
            uint256[3] memory offs = [sec[0], (sec[0] + sec[1]) / 2, sec[1] - 1];
            for (uint256 j = 0; j < 3; ++j) {
                bytes memory bad = bytes.concat(proof);
                bad[offs[j]] = bytes1(uint8(bad[offs[j]]) ^ 1);
                vm.expectRevert();
                v.verify(pis, bad);
            }
        }
        assertEq(_section(json, "trace_commitment")[0], 0);
        assertEq(_section(json, "aux_commitment")[0], 64);
        assertEq(_section(json, "pcs_fri_openings")[1], proof.length);
        assertEq(json.readUint(".proof_bytes"), proof.length);
    }

    function _load(string memory dir, uint256 i)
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
        for (uint256 i = 0; i < 4; ++i) {
            b[off + i] = bytes1(uint8(x >> (8 * i)));
        }
    }
}
// forge-lint: disable-end(unsafe-typecast)
