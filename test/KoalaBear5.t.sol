// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";

/// @notice External harness so tests can exercise `calldata`-reading helpers and `expectRevert`.
contract KoalaBear5Harness {
    function checkCalldataFields(bytes calldata data) external pure {
        uint256 off;
        uint256 len;
        assembly ("memory-safe") {
            off := data.offset
            len := data.length
        }
        KoalaBear5.checkCalldataFields(off, len);
    }

    function loadCalldata(bytes calldata data) external pure returns (EF5) {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        return KoalaBear5.loadCalldata(off);
    }

    function loadCalldataMont(bytes calldata data) external pure returns (EF5) {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        return KoalaBear5.loadCalldataMont(off);
    }

    function loadCalldataMontLE(bytes calldata data) external pure returns (EF5) {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        return KoalaBear5.loadCalldataMontLE(off);
    }

    function checkCalldataFieldsLE(bytes calldata data) external pure {
        uint256 off;
        uint256 len;
        assembly ("memory-safe") {
            off := data.offset
            len := data.length
        }
        KoalaBear5.checkCalldataFieldsLE(off, len);
    }

    function inv(EF5 a) external pure returns (EF5) {
        return KoalaBear5.inv(a);
    }

    function invBase(uint256 a) external pure returns (uint256) {
        return KoalaBear5.invBase(a);
    }
}

/// @title KoalaBear5Test
/// @notice Property fuzz tests + surgical boundary/regression tests for KoalaBear^5 arithmetic
///         and canonical encoding checks.
contract KoalaBear5Test is Test {
    uint256 private constant P = KoalaBear5.P;
    KoalaBear5Harness private harness;

    function setUp() public {
        harness = new KoalaBear5Harness();
    }

    function _boundEF5(uint256 s0, uint256 s1, uint256 s2, uint256 s3, uint256 s4) private pure returns (EF5) {
        return KoalaBear5.pack(s0 % P, s1 % P, s2 % P, s3 % P, s4 % P);
    }

    // -------------------------------------------------------------------------
    // Field-axiom property fuzz tests
    // -------------------------------------------------------------------------

    function testFuzz_RingAxioms(uint256[5] memory sa, uint256[5] memory sb, uint256[5] memory sc) public pure {
        EF5 a = _boundEF5(sa[0], sa[1], sa[2], sa[3], sa[4]);
        EF5 b = _boundEF5(sb[0], sb[1], sb[2], sb[3], sb[4]);
        EF5 c = _boundEF5(sc[0], sc[1], sc[2], sc[3], sc[4]);

        // Closure (canonical outputs)
        EF5 ab = KoalaBear5.mul(a, b);
        EF5 aPlusB = KoalaBear5.add(a, b);
        EF5 aMinusB = KoalaBear5.sub(a, b);
        assertTrue(KoalaBear5.isCanonical(ab));
        assertTrue(KoalaBear5.isCanonical(aPlusB));
        assertTrue(KoalaBear5.isCanonical(aMinusB));

        // Commutativity
        assertEq(EF5.unwrap(aPlusB), EF5.unwrap(KoalaBear5.add(b, a)));
        assertEq(EF5.unwrap(ab), EF5.unwrap(KoalaBear5.mul(b, a)));

        // Additive inverse & roundtrip
        assertEq(EF5.unwrap(KoalaBear5.add(a, KoalaBear5.neg(a))), 0);
        assertEq(EF5.unwrap(KoalaBear5.add(aMinusB, b)), EF5.unwrap(a));

        // Associativity & distributivity
        assertEq(EF5.unwrap(KoalaBear5.mul(ab, c)), EF5.unwrap(KoalaBear5.mul(a, KoalaBear5.mul(b, c))));
        assertEq(
            EF5.unwrap(KoalaBear5.mul(a, KoalaBear5.add(b, c))), EF5.unwrap(KoalaBear5.add(ab, KoalaBear5.mul(a, c)))
        );
    }

    function testFuzz_InverseAndFrobenius(uint256[5] memory sa, uint256 scalar) public pure {
        EF5 a = _boundEF5(sa[0], sa[1], sa[2], sa[3], sa[4]);
        uint256 s = scalar % P;

        // mulBase matches lifting scalar to EF5
        EF5 lifted = KoalaBear5.pack(s, 0, 0, 0, 0);
        assertEq(EF5.unwrap(KoalaBear5.mulBase(a, s)), EF5.unwrap(KoalaBear5.mul(a, lifted)));

        // Frobenius^5 == identity
        EF5 f = a;
        for (uint256 i = 0; i < 5; ++i) {
            f = KoalaBear5.frobenius(f);
            assertTrue(KoalaBear5.isCanonical(f));
        }
        assertEq(EF5.unwrap(f), EF5.unwrap(a));

        // Multiplicative inverse
        if (EF5.unwrap(a) != 0) {
            EF5 aInv = KoalaBear5.inv(a);
            assertTrue(KoalaBear5.isCanonical(aInv));
            assertEq(EF5.unwrap(KoalaBear5.mul(a, aInv)), EF5.unwrap(KoalaBear5.ONE));
        }
        if (s != 0) {
            uint256 sInv = KoalaBear5.invBase(s);
            assertLt(sInv, P);
            assertEq(mulmod(s, sInv, P), 1);
        }
    }

    function testFuzz_CanonicalWordMatchesReference(uint256 word) public pure {
        bool expected = true;
        for (uint256 i = 0; i < 8; ++i) {
            uint256 lane = (word >> (32 * i)) & 0xffffffff;
            if (lane >= P) {
                expected = false;
                break;
            }
        }
        assertEq(KoalaBear5.isCanonicalWord(word), expected);
    }

    function testFuzz_LoadCalldataMontMatchesCanonical(uint256[5] memory raw) public view {
        uint256 c0 = raw[0] % P;
        uint256 c1 = raw[1] % P;
        uint256 c2 = raw[2] % P;
        uint256 c3 = raw[3] % P;
        uint256 c4 = raw[4] % P;

        // Encode in Montgomery form: m = c * 2^32 mod P.
        uint256 r = (1 << 32) % P;
        bytes memory montBytes = abi.encodePacked(
            uint32(mulmod(c0, r, P)),
            uint32(mulmod(c1, r, P)),
            uint32(mulmod(c2, r, P)),
            uint32(mulmod(c3, r, P)),
            uint32(mulmod(c4, r, P))
        );
        EF5 got = harness.loadCalldataMont(montBytes);
        assertEq(EF5.unwrap(got), EF5.unwrap(KoalaBear5.pack(c0, c1, c2, c3, c4)));

        // Roundtrip canonical -> storeMontLE -> checkCalldataFieldsLE -> loadCalldataMontLE.
        bytes memory leBuf = new bytes(32);
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := add(leBuf, 32)
        }
        KoalaBear5.storeMontLE(ptr, got);
        bytes memory le20 = new bytes(20);
        for (uint256 i = 0; i < 20; ++i) {
            le20[i] = leBuf[i];
        }
        harness.checkCalldataFieldsLE(le20);
        assertEq(EF5.unwrap(harness.loadCalldataMontLE(le20)), EF5.unwrap(got));
    }

    function testFuzz_BatchInv(uint256[5] memory s0, uint256[5] memory s1, uint256[5] memory s2) public pure {
        EF5[] memory orig = new EF5[](3);
        orig[0] = _boundEF5(s0[0] | 1, s0[1], s0[2], s0[3], s0[4]);
        orig[1] = _boundEF5(s1[0] | 1, s1[1], s1[2], s1[3], s1[4]);
        orig[2] = _boundEF5(s2[0] | 1, s2[1], s2[2], s2[3], s2[4]);

        EF5[] memory invs = new EF5[](3);
        for (uint256 i = 0; i < 3; ++i) {
            invs[i] = orig[i];
        }
        KoalaBear5.batchInv(invs);
        for (uint256 i = 0; i < 3; ++i) {
            assertEq(EF5.unwrap(KoalaBear5.mul(orig[i], invs[i])), 1);
        }
    }

    // -------------------------------------------------------------------------
    // Surgical boundary & regression tests (edges random fuzzing rarely hits)
    // -------------------------------------------------------------------------

    function test_BoundaryMaxCanonicalLanes() public pure {
        uint256 pm1 = P - 1;
        EF5 maxElem = KoalaBear5.pack(pm1, pm1, pm1, pm1, pm1);

        // Max + Max, Max - 0, 0 - Max, Max * Max must stay canonical and exact.
        EF5 sum = KoalaBear5.add(maxElem, maxElem);
        assertTrue(KoalaBear5.isCanonical(sum));
        assertEq(EF5.unwrap(sum), EF5.unwrap(KoalaBear5.pack(P - 2, P - 2, P - 2, P - 2, P - 2)));

        EF5 negMax = KoalaBear5.sub(KoalaBear5.ZERO, maxElem);
        assertEq(EF5.unwrap(negMax), EF5.unwrap(KoalaBear5.pack(1, 1, 1, 1, 1)));

        EF5 sq = KoalaBear5.mul(maxElem, maxElem);
        assertTrue(KoalaBear5.isCanonical(sq));
        assertEq(EF5.unwrap(KoalaBear5.mul(maxElem, KoalaBear5.inv(maxElem))), 1);
    }

    function test_ZeroDivisionReverts() public {
        vm.expectRevert(KoalaBear5.DivisionByZero.selector);
        harness.inv(KoalaBear5.ZERO);

        vm.expectRevert(KoalaBear5.DivisionByZero.selector);
        harness.invBase(0);
    }

    function test_NonCanonicalLanesRejectedInEveryPosition() public {
        // Test 1..11 elements (covers partial trailing word and multi-word loops)
        // with p - 1 accepted and {p, 2^31, 2^32 - 1} rejected at every index.
        uint32[3] memory badVals = [uint32(P), uint32(1 << 31), type(uint32).max];
        for (uint256 count = 1; count <= 11; ++count) {
            bytes memory good = new bytes(count * 4);
            for (uint256 i = 0; i < count; ++i) {
                uint32 v = uint32(P - 1);
                good[4 * i] = bytes1(uint8(v >> 24));
                good[4 * i + 1] = bytes1(uint8(v >> 16));
                good[4 * i + 2] = bytes1(uint8(v >> 8));
                good[4 * i + 3] = bytes1(uint8(v));
            }
            harness.checkCalldataFields(good);

            for (uint256 idx = 0; idx < count; ++idx) {
                for (uint256 b = 0; b < badVals.length; ++b) {
                    bytes memory mutated = bytes.concat(good);
                    uint32 bad = badVals[b];
                    mutated[4 * idx] = bytes1(uint8(bad >> 24));
                    mutated[4 * idx + 1] = bytes1(uint8(bad >> 16));
                    mutated[4 * idx + 2] = bytes1(uint8(bad >> 8));
                    mutated[4 * idx + 3] = bytes1(uint8(bad));
                    vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
                    harness.checkCalldataFields(mutated);
                }
            }
        }

        // Trailing non-4-byte-aligned calldata must also revert.
        vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
        harness.checkCalldataFields(hex"0000000100");
    }

    function testFuzz_MulMatchesSchoolbook(uint32[5] memory aIn, uint32[5] memory bIn) public pure {
        uint256[5] memory a;
        uint256[5] memory b;
        for (uint256 i = 0; i < 5; ++i) {
            a[i] = uint256(aIn[i]) % P;
            b[i] = uint256(bIn[i]) % P;
        }
        uint256[9] memory c;
        for (uint256 i = 0; i < 5; ++i) {
            for (uint256 j = 0; j < 5; ++j) {
                c[i + j] = addmod(c[i + j], mulmod(a[i], b[j], P), P);
            }
        }
        // Reduce mod X^5 + X^2 - 1 (X^5 = 1 - X^2):
        // X^5 -> 1 - X^2, X^6 -> X - X^3, X^7 -> X^2 - X^4, X^8 -> X^3 - (1 - X^2) = -1 + X^2 + X^3.
        uint256 e0 = addmod(addmod(c[0], c[5], P), P - c[8], P);
        uint256 e1 = addmod(c[1], c[6], P);
        uint256 e2 = addmod(addmod(c[2], P - c[5], P), addmod(c[7], c[8], P), P);
        uint256 e3 = addmod(addmod(c[3], P - c[6], P), c[8], P);
        uint256 e4 = addmod(c[4], P - c[7], P);

        EF5 got = KoalaBear5.mul(
            KoalaBear5.pack(a[0], a[1], a[2], a[3], a[4]), KoalaBear5.pack(b[0], b[1], b[2], b[3], b[4])
        );
        assertTrue(KoalaBear5.isCanonical(got));
        (uint256 r0, uint256 r1, uint256 r2, uint256 r3, uint256 r4) = KoalaBear5.unpack(got);
        assertEq(r0, e0);
        assertEq(r1, e1);
        assertEq(r2, e2);
        assertEq(r3, e3);
        assertEq(r4, e4);
    }
}
