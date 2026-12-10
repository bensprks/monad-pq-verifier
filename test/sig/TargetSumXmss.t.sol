// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {TargetSumXmss} from "../../src/sig/TargetSumXmss.sol";
import {TargetSumXmssRef as Ref} from "./TargetSumXmssRef.sol";
import {TargetSumXmssAccountBase, TargetSumXmssAccountBench} from "./TargetSumXmssBench.sol";

/// @dev External harness so tests pass `bytes calldata` signatures to the library.
contract TargetSumXmssHarness {
    function verify(
        TargetSumXmss.Params p,
        bytes32 seed,
        bytes32 root,
        uint256 leafIndex,
        bytes32 message,
        bytes calldata sig
    ) external pure returns (bool) {
        return TargetSumXmss.verify(p, seed, root, leafIndex, message, sig);
    }

    function params(uint256 b, uint256 v, uint256 t, uint256 h) external pure returns (TargetSumXmss.Params) {
        return TargetSumXmss.params(b, v, t, h);
    }
}

contract TargetSumXmssTest is Test {
    TargetSumXmssHarness internal harness;
    Ref.Key internal smallKey;

    // Known answers from `prover/src/target_sum_xmss.rs::tests::known_answers` (master `testMaster(1)`).
    bytes32 internal constant KAT_SEED = 0xc8c367ff2918244c50af7212c27ef4aecc0fcba7516f30f966c73a00b0504e04;
    bytes32 internal constant KAT_H2_ROOT = 0x028b3e4e7e17b36f4e1d36253e6f954463379eb400faca947363a8dca9041f9f;
    bytes32 internal constant KAT_H2_SIG_HASH = 0x000a73a96476ae52b6aedddacac040a30427820aaf41e29b52f05dfe6ce9768c;
    bytes32 internal constant KAT_H10_ROOT = 0x19c7e91b5622864fae2b69108293cc7b6e97bcf175599980ffd8e2e960ab11ac;
    bytes32 internal constant KAT_H10_SIG_HASH = 0x8fb74ac4f910ff9fbefb0617595a0a0bb48abbfb85e3ea446548f83e441aaa1a;

    function setUp() public {
        harness = new TargetSumXmssHarness();
        Ref.Key memory k = Ref.generate(Ref.Params(4, 64, 480, 2), Ref.testMaster(2));
        smallKey.p = k.p;
        smallKey.seed = k.seed;
        smallKey.skSeed = k.skSeed;
        smallKey.prfKey = k.prfKey;
        smallKey.root = k.root;
        for (uint256 l = 0; l < k.levels.length; ++l) {
            smallKey.levels.push(k.levels[l]);
        }
    }

    function pack(Ref.Params memory p) internal pure returns (TargetSumXmss.Params) {
        return TargetSumXmss.params(p.b, p.v, p.t, p.h);
    }

    function check(Ref.Key memory k, uint256 ep, bytes32 message, bytes memory sig) internal view returns (bool ok) {
        ok = harness.verify(pack(k.p), k.seed, k.root, ep, message, sig);
        assertEq(ok, Ref.verify(k.p, k.seed, k.root, ep, message, sig), "Yul and reference verifiers disagree");
    }

    function flip(bytes memory sig, uint256 i, uint8 mask) internal pure returns (bytes memory m) {
        m = bytes.concat(sig);
        m[i] = m[i] ^ bytes1(mask);
    }

    /// @dev Structured mutations of one valid signature: every byte flipped, wrong leaf index (both
    ///      neighbours and past the tree), wrong root, seed and message, rho from neighbouring
    ///      grinding counters, and every truncation or extension by one byte or one word.
    function assertMutationsReject(Ref.Key memory k, uint256 ep, bytes32 message, bytes memory sig, uint256 counter)
        internal
        view
    {
        TargetSumXmss.Params p = pack(k.p);
        for (uint256 i = 0; i < sig.length; ++i) {
            sig[i] ^= 0x01;
            assertFalse(harness.verify(p, k.seed, k.root, ep, message, sig), "byte flip");
            sig[i] ^= 0x01;
        }
        uint256 n = 1 << k.p.h;
        assertFalse(check(k, (ep + 1) % n, message, sig), "next leaf");
        assertFalse(check(k, (ep + n - 1) % n, message, sig), "previous leaf");
        assertFalse(check(k, ep + n, message, sig), "leaf past the tree");
        assertFalse(harness.verify(p, k.seed, k.root, type(uint256).max, message, sig), "max leaf");
        assertFalse(harness.verify(p, k.seed, ~k.root, ep, message, sig), "wrong root");
        assertFalse(harness.verify(p, ~k.seed, k.root, ep, message, sig), "wrong seed");
        assertFalse(check(k, ep, ~message, sig), "wrong message");
        bytes memory rest = new bytes(sig.length - 32);
        for (uint256 i = 0; i < rest.length; ++i) {
            rest[i] = sig[32 + i];
        }
        assertFalse(check(k, ep, message, bytes.concat(Ref.rho(k, ep, counter + 1, message), rest)), "next counter rho");
        if (counter > 0) {
            assertFalse(
                check(k, ep, message, bytes.concat(Ref.rho(k, ep, counter - 1, message), rest)), "previous counter rho"
            );
        }
        assertFalse(harness.verify(p, k.seed, k.root, ep, message, bytes.concat(sig, hex"00")), "extra byte");
        assertFalse(harness.verify(p, k.seed, k.root, ep, message, bytes.concat(sig, bytes32(0))), "extra word");
        assertFalse(harness.verify(p, k.seed, k.root, ep, message, rest), "missing word");
        assertFalse(harness.verify(p, k.seed, k.root, ep, message, ""), "empty");
    }

    function test_KnownAnswerSmall() public view {
        Ref.Key memory k = Ref.generate(Ref.Params(4, 64, 480, 2), Ref.testMaster(1));
        (bytes memory sig, uint256 counter) = Ref.sign(k, 3, Ref.testMessage(3));
        assertEq(k.seed, KAT_SEED);
        assertEq(k.root, KAT_H2_ROOT);
        assertEq(counter, 40);
        assertEq(keccak256(sig), KAT_H2_SIG_HASH);
        assertTrue(check(k, 3, Ref.testMessage(3), sig));
    }

    /// @dev The production `W16_H10` set: Rust known answer, then the full structured mutation sweep.
    function test_KnownAnswerAndMutationsW16H10() public view {
        Ref.Key memory k = Ref.generate(Ref.Params(4, 64, 512, 10), Ref.testMaster(1));
        bytes32 message = Ref.testMessage(1023);
        (bytes memory sig, uint256 counter) = Ref.sign(k, 1023, message);
        assertEq(k.seed, KAT_SEED);
        assertEq(k.root, KAT_H10_ROOT);
        assertEq(counter, 253);
        assertEq(keccak256(sig), KAT_H10_SIG_HASH);
        assertEq(sig.length, 2400);
        assertTrue(harness.verify(TargetSumXmss.W16_H10, k.seed, k.root, 1023, message, sig));
        assertTrue(check(k, 1023, message, sig));
        assertMutationsReject(k, 1023, message, sig, counter);
    }

    function test_ProductionParameterSets() public pure {
        assertEq(
            TargetSumXmss.Params.unwrap(TargetSumXmss.W16_H10),
            TargetSumXmss.Params.unwrap(TargetSumXmss.params(4, 64, 512, 10))
        );
        assertEq(
            TargetSumXmss.Params.unwrap(TargetSumXmss.W16_H14),
            TargetSumXmss.Params.unwrap(TargetSumXmss.params(4, 64, 512, 14))
        );
        assertEq(TargetSumXmss.signatureLength(TargetSumXmss.W16_H10), 2400);
        assertEq(TargetSumXmss.signatureLength(TargetSumXmss.W16_H14), 2528);
    }

    /// @dev A `w = 2^b` sweep set at height 3: first, middle and last leaves sign and verify, and the
    ///      middle signature passes the structured mutation sweep.
    function checkSweepSet(uint256 b) internal view {
        uint256 v = 256 / b;
        Ref.Key memory k = Ref.generate(Ref.Params(b, v, (v * ((1 << b) - 1) + 1) / 2, 3), Ref.testMaster(7));
        for (uint256 ep = 0; ep < 8; ep += 3) {
            (bytes memory sig, uint256 counter) = Ref.sign(k, ep, Ref.testMessage(ep));
            assertTrue(check(k, ep, Ref.testMessage(ep), sig), "valid sweep signature");
            if (ep == 3) assertMutationsReject(k, ep, Ref.testMessage(ep), sig, counter);
        }
    }

    function test_SweepW4() public view {
        checkSweepSet(2);
    }

    function test_SweepW8() public view {
        checkSweepSet(3);
    }

    function test_SweepW16() public view {
        checkSweepSet(4);
    }

    function test_SweepW32() public view {
        checkSweepSet(5);
    }

    function testFuzz_ValidSignaturesVerify(uint256 ep, bytes32 message) public view {
        Ref.Key memory k = smallKey;
        ep = bound(ep, 0, 3);
        (bytes memory sig,) = Ref.sign(k, ep, message);
        assertTrue(check(k, ep, message, sig));
    }

    function testFuzz_FlippedBitsReject(uint256 ep, bytes32 message, uint256 pos, uint8 bit) public view {
        Ref.Key memory k = smallKey;
        ep = bound(ep, 0, 3);
        (bytes memory sig,) = Ref.sign(k, ep, message);
        pos = bound(pos, 0, sig.length - 1);
        assertFalse(check(k, ep, message, flip(sig, pos, uint8(1) << (bit % 8))));
    }

    function testFuzz_RandomSignaturesReject(bytes32 noise, uint256 ep, bytes32 message) public view {
        Ref.Key memory k = smallKey;
        bytes memory sig = new bytes(32 * (1 + 64 + 2));
        for (uint256 i = 0; i < sig.length; i += 32) {
            bytes32 w = keccak256(abi.encode(noise, i));
            assembly ("memory-safe") {
                mstore(add(add(sig, 0x20), i), w)
            }
        }
        assertFalse(check(k, ep, message, sig));
    }

    function testFuzz_WrongLengthRejects(uint256 len, uint256 ep, bytes32 message) public view {
        Ref.Key memory k = smallKey;
        len = bound(len, 0, 4096);
        vm.assume(len != 32 * (1 + 64 + 2));
        assertFalse(check(k, ep, message, new bytes(len)));
    }

    function testFuzz_InvalidParametersRevert(uint256 b, uint256 v, uint256 t, uint256 h) public {
        b = bound(b, 0, 300);
        v = bound(v, 0, 300);
        t = bound(t, 0, 1 << 16);
        h = bound(h, 0, 40);
        bool valid = b >= 1 && b <= 8 && v >= 1 && v * b <= 256 && t <= v * ((1 << b) - 1) && h >= 1 && h <= 32;
        if (!valid) vm.expectRevert(TargetSumXmss.InvalidParameters.selector);
        harness.params(b, v, t, h);
    }

    /// @dev The account must retire leaves monotonically: replaying or going back reverts, skipping is allowed.
    function test_AccountEnforcesOneTimeLeaves() public {
        Ref.Key memory k = smallKey;
        TargetSumXmssAccountBench account = new TargetSumXmssAccountBench(pack(k.p), k.seed, k.root);
        (bytes memory sig0,) = Ref.sign(k, 0, Ref.testMessage(0));
        (bytes memory sig2,) = Ref.sign(k, 2, Ref.testMessage(2));
        (bytes memory sig1,) = Ref.sign(k, 1, Ref.testMessage(1));
        account.consume(0, Ref.testMessage(0), sig0);
        assertEq(account.nextLeaf(), 1);
        vm.expectRevert(TargetSumXmssAccountBase.LeafAlreadyUsed.selector);
        account.consume(0, Ref.testMessage(0), sig0);
        account.consume(2, Ref.testMessage(2), sig2);
        assertEq(account.nextLeaf(), 3);
        vm.expectRevert(TargetSumXmssAccountBase.LeafAlreadyUsed.selector);
        account.consume(1, Ref.testMessage(1), sig1);
        vm.expectRevert(TargetSumXmssAccountBase.InvalidSignature.selector);
        account.consume(3, Ref.testMessage(3), sig2);
    }
}
