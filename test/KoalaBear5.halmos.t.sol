// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5, M48, M96, MASK_02, PL48} from "../src/fields/KoalaBear5.sol";

/// @title KoalaBear5SymbolicTest
/// @notice Halmos-compatible symbolic checks (`check_*`) proving canonical range checking
///         (big- and little-endian), branchless SWAR add/sub and `mulX` correctness over the entire
///         input domain.
/// @dev Run with `halmos --contract KoalaBear5SymbolicTest` (and also runnable as Foundry fuzz tests).
contract KoalaBear5SymbolicTest is Test {
    uint256 private constant P = KoalaBear5.P;

    /// @dev Lane `i` of `word` (as a big-endian 32-bit value) is `< P`. The checks below call this once per
    ///      lane instead of looping: Halmos bounds loop unrolling (default 2), and a bounded 8-lane loop
    ///      would leave paths unexplored.
    function _laneOk(uint256 word, uint256 i) private pure returns (bool) {
        return ((word >> (32 * i)) & 0xffffffff) < P;
    }

    /// @dev Lane `i` of `word`, read as a little-endian 32-bit value, is `< P`.
    function _leLaneOk(uint256 word, uint256 i) private pure returns (bool) {
        uint256 y = (word >> (32 * i)) & 0xffffffff;
        uint256 x = ((y & 0xff) << 24) | (((y >> 8) & 0xff) << 16) | (((y >> 16) & 0xff) << 8) | (y >> 24);
        return x < P;
    }

    /// @notice Proves `isCanonicalWord` matches lane-by-lane `< P` for all 2^256 words.
    function check_isCanonicalWord_exact(uint256 word) public pure {
        bool expected = _laneOk(word, 0) && _laneOk(word, 1) && _laneOk(word, 2) && _laneOk(word, 3) && _laneOk(word, 4)
            && _laneOk(word, 5) && _laneOk(word, 6) && _laneOk(word, 7);
        assert(KoalaBear5.isCanonicalWord(word) == expected);
    }

    /// @notice Proves `add` and `sub` produce exact canonical outputs without cross-lane carry.
    function check_addSub_exact(
        uint32 a0,
        uint32 a1,
        uint32 a2,
        uint32 a3,
        uint32 a4,
        uint32 b0,
        uint32 b1,
        uint32 b2,
        uint32 b3,
        uint32 b4
    ) public pure {
        vm.assume(a0 < P && a1 < P && a2 < P && a3 < P && a4 < P);
        vm.assume(b0 < P && b1 < P && b2 < P && b3 < P && b4 < P);

        EF5 a = KoalaBear5.pack(a0, a1, a2, a3, a4);
        EF5 b = KoalaBear5.pack(b0, b1, b2, b3, b4);

        (uint256 s0, uint256 s1, uint256 s2, uint256 s3, uint256 s4) = KoalaBear5.unpack(KoalaBear5.add(a, b));
        assert(s0 == addmod(a0, b0, P));
        assert(s1 == addmod(a1, b1, P));
        assert(s2 == addmod(a2, b2, P));
        assert(s3 == addmod(a3, b3, P));
        assert(s4 == addmod(a4, b4, P));

        (uint256 d0, uint256 d1, uint256 d2, uint256 d3, uint256 d4) = KoalaBear5.unpack(KoalaBear5.sub(a, b));
        assert(d0 == addmod(a0, P - b0, P));
        assert(d1 == addmod(a1, P - b1, P));
        assert(d2 == addmod(a2, P - b2, P));
        assert(d3 == addmod(a3, P - b3, P));
        assert(d4 == addmod(a4, P - b4, P));
    }

    /// @notice Proves the rotate-by-8 little-endian check: for every word, `isCanonicalWord(rot8Lanes(w))`
    ///         holds iff every 32-bit lane, read as a little-endian value, is `< P`.
    function check_rot8LittleEndian_exact(uint256 word) public pure {
        bool expected = _leLaneOk(word, 0) && _leLaneOk(word, 1) && _leLaneOk(word, 2) && _leLaneOk(word, 3)
            && _leLaneOk(word, 4) && _leLaneOk(word, 5) && _leLaneOk(word, 6) && _leLaneOk(word, 7);
        assert(KoalaBear5.isCanonicalWord(KoalaBear5.rot8Lanes(word)) == expected);
    }

    /// @notice Proves `mulX` (multiplication by `X`, `X^5 = 1 - X^2`) exact on canonical inputs.
    function check_mulX_exact(uint32 a0, uint32 a1, uint32 a2, uint32 a3, uint32 a4) public pure {
        vm.assume(a0 < P && a1 < P && a2 < P && a3 < P && a4 < P);
        (uint256 r0, uint256 r1, uint256 r2, uint256 r3, uint256 r4) =
            KoalaBear5.unpack(KoalaBear5.mulX(KoalaBear5.pack(a0, a1, a2, a3, a4)));
        assert(r0 == a4);
        assert(r1 == a0);
        assert(r2 == addmod(a1, P - a4, P));
        assert(r3 == a2);
        assert(r4 == a3);
    }

    /// @notice Proves `FriFold.ifft4`'s packed 48-bit SWAR butterfly biases never underflow or carry
    ///         between lanes and satisfy the exact lane bounds (`c0, c2 < 4P`; `c1, c3 < 3P`).
    function check_friFold_ifft4_bounds(uint32 y0, uint32 y1, uint32 y2, uint32 y3, uint32 a3) public pure {
        vm.assume(y0 < P && y1 < P && y2 < P && y3 < P && a3 < P);
        // Pack identical worst-case-capable lanes across all 5 48-bit slots (`PL48` tests cross-lane carry).
        uint256 p0 = EF5.unwrap(KoalaBear5.pack(y0, y1, y2, y3, y0));
        uint256 p1 = EF5.unwrap(KoalaBear5.pack(y1, y2, y3, y0, y1));
        uint256 p2 = EF5.unwrap(KoalaBear5.pack(y2, y3, y0, y1, y2));
        uint256 p3 = EF5.unwrap(KoalaBear5.pack(y3, y0, y1, y2, y3));
        uint256 pa3 = EF5.unwrap(KoalaBear5.pack(a3, a3, a3, a3, a3));

        uint256 a0 = p0 + p1;
        uint256 a1 = (p0 + PL48) - p1;
        uint256 a2 = p2 + p3;
        uint256 c0 = a0 + a2;
        uint256 c1 = a1 + pa3;
        uint256 c2 = (a0 + (PL48 << 1)) - a2;
        uint256 c3 = (a1 + PL48) - pa3;

        // Lane 0 exact match (zero cross-lane borrow/carry) and strict bounds across all 5 lanes.
        assert((c0 & M48) == uint256(y0) + y1 + y2 + y3);
        assert((c1 & M48) == uint256(y0) + P - y1 + a3);
        assert((c2 & M48) == uint256(y0) + y1 + 2 * P - y2 - y3);
        assert((c3 & M48) == uint256(y0) + 2 * P - y1 - a3);
        assert((c0 & M48) < 4 * P && ((c0 >> 192) & M48) < 4 * P);
        assert((c1 & M48) < 3 * P && ((c1 >> 192) & M48) < 3 * P);
        assert((c2 & M48) < 4 * P && ((c2 >> 192) & M48) < 4 * P && (c2 & M48) >= 2);
        assert((c3 & M48) < 3 * P && ((c3 >> 192) & M48) < 3 * P && (c3 & M48) >= 2);
    }

    /// @notice Proves `FriFold`'s arity-8 packed 48-bit SWAR subtraction biases never underflow or
    ///         carry between lanes and keep every lane `< 8P < 2^34` for all valid `ifft4` outputs.
    function check_friFold_arity8_bounds(
        uint64 b0,
        uint64 b1,
        uint64 b2,
        uint64 b3,
        uint64 b4,
        uint32 t1,
        uint32 t2,
        uint32 t3
    ) public pure {
        vm.assume(b0 < 4 * P && b1 < 3 * P && b2 < 4 * P && b3 < 3 * P && b4 < 4 * P);
        vm.assume(t1 < P && t2 < P && t3 < P);
        // Pack across all 5 48-bit lanes to verify zero cross-lane borrow/carry in `FriFold.sol:107-115`.
        uint256 mult = 1 | (uint256(1) << 48) | (uint256(1) << 96) | (uint256(1) << 144) | (uint256(1) << 192);
        uint256 pb0 = uint256(b0) * mult;
        uint256 pb1 = uint256(b1) * mult;
        uint256 pb2 = uint256(b2) * mult;
        uint256 pb3 = uint256(b3) * mult;
        uint256 pb4 = uint256(b4) * mult;
        uint256 pt1 = uint256(t1) * mult;
        uint256 pt2 = uint256(t2) * mult;
        uint256 pt3 = uint256(t3) * mult;

        uint256 c0 = pb0 + pb4;
        uint256 c1 = pb1 + pt1;
        uint256 c2 = pb2 + pt2;
        uint256 c3 = pb3 + pt3;
        uint256 c4 = (pb0 + (PL48 << 2)) - pb4;
        uint256 c5 = (pb1 + PL48) - pt1;
        uint256 c6 = (pb2 + PL48) - pt2;
        uint256 c7 = (pb3 + PL48) - pt3;

        assert((c0 & M48) == uint256(b0) + b4 && (c0 >> 192) < 8 * P);
        assert((c1 & M48) == uint256(b1) + t1 && (c1 >> 192) < 4 * P);
        assert((c2 & M48) == uint256(b2) + t2 && (c2 >> 192) < 5 * P);
        assert((c3 & M48) == uint256(b3) + t3 && (c3 >> 192) < 4 * P);
        assert((c4 & M48) == uint256(b0) + 4 * P - b4 && (c4 >> 192) < 8 * P && (c4 & M48) >= 1);
        assert((c5 & M48) == uint256(b1) + P - t1 && (c5 >> 192) < 4 * P && (c5 & M48) >= 1);
        assert((c6 & M48) == uint256(b2) + P - t2 && (c6 >> 192) < 5 * P && (c6 & M48) >= 1);
        assert((c7 & M48) == uint256(b3) + P - t3 && (c7 >> 192) < 4 * P && (c7 & M48) >= 1);
    }

    /// @notice Proves `subBase` and `mulBase` match modular arithmetic with canonical outputs.
    function check_subBase_mulBase_exact(uint32 a0, uint32 a1, uint32 a2, uint32 a3, uint32 a4, uint32 s) public pure {
        vm.assume(a0 < P && a1 < P && a2 < P && a3 < P && a4 < P && s < P);
        EF5 a = KoalaBear5.pack(a0, a1, a2, a3, a4);
        EF5 d = KoalaBear5.subBase(a, s);
        assert(KoalaBear5.isCanonical(d));
        (uint256 d0, uint256 d1, uint256 d2, uint256 d3, uint256 d4) = KoalaBear5.unpack(d);
        assert(d0 == addmod(a0, P - s, P) && d1 == a1 && d2 == a2 && d3 == a3 && d4 == a4);
        assert(EF5.unwrap(KoalaBear5.mulBase(a, 1)) == EF5.unwrap(a));
        EF5 m = KoalaBear5.mulBase(KoalaBear5.pack(a0, a0, a0, a0, a0), s);
        assert(KoalaBear5.isCanonical(m));
        uint256 exp = mulmod(a0, s, P);
        (uint256 m0, uint256 m1, uint256 m2, uint256 m3, uint256 m4) = KoalaBear5.unpack(m);
        assert(m0 == exp && m1 == exp && m2 == exp && m3 == exp && m4 == exp);
    }

    /// @notice Proves `KoalaBear5.mul` `BIAS = P << 40` avoids underflow and uint256 overflow.
    function check_mul_biasNoUnderflow_exact(
        uint32 a0,
        uint32 a1,
        uint32 a2,
        uint32 a3,
        uint32 a4,
        uint32 b0,
        uint32 b1,
        uint32 b2,
        uint32 b3,
        uint32 b4
    ) public pure {
        vm.assume(a0 < P && a1 < P && a2 < P && a3 < P && a4 < P && b0 < P && b1 < P && b2 < P && b3 < P && b4 < P);
        uint256 bias = 0x7f0000010000000000;
        assert(bias % P == 0);
        uint256 c0 = uint256(a0) * b0;
        uint256 c1 = uint256(a0) * b1 + uint256(a1) * b0;
        uint256 c2 = uint256(a0) * b2 + uint256(a1) * b1 + uint256(a2) * b0;
        uint256 c3 = uint256(a0) * b3 + uint256(a1) * b2 + uint256(a2) * b1 + uint256(a3) * b0;
        uint256 c4 = uint256(a0) * b4 + uint256(a1) * b3 + uint256(a2) * b2 + uint256(a3) * b1 + uint256(a4) * b0;
        uint256 c5 = uint256(a1) * b4 + uint256(a2) * b3 + uint256(a3) * b2 + uint256(a4) * b1;
        uint256 c6 = uint256(a2) * b4 + uint256(a3) * b3 + uint256(a4) * b2;
        uint256 c7 = uint256(a3) * b4 + uint256(a4) * b3;
        uint256 c8 = uint256(a4) * b4;
        assert(c5 < bias && c6 < bias && c7 < bias && c8 < bias);
        uint256 lim = type(uint128).max;
        assert(
            c0 + c5 + (bias - c8) < lim && c1 + c6 < lim && c2 + c7 + c8 + (bias - c5) < lim
                && c3 + c8 + (bias - c6) < lim && c4 + (bias - c7) < lim
        );
    }

    // `KoalaBear5.mul` kernel exactness, composed by substituting equal uint256 values: `split` (canonical
    // `a` => `ae = a0 + (a2 << 96)`, ...) -> `shift` (`<< 96` = `* 2^96`) -> `blockProduct` / `blockScalar` (each
    // block MUL and sum, mod 2^256, is a lane form in `p_ij = a_i * b_j`) -> `productBound` (`p_ij <= (P-1)^2`)
    // -> `laneExtract` (masks and shifts recover `c0..c7` with no carry or wrap). The `* 2^96` form lets the
    // solver normalize products as polynomials; the `<< 96` form times out.

    /// @notice Proves the parity split of a canonical packed EF5 into 96-bit-spaced blocks.
    function check_mulKernel_split(uint32 a0, uint32 a1, uint32 a2, uint32 a3, uint32 a4) public pure {
        vm.assume(a0 < P && a1 < P && a2 < P && a3 < P && a4 < P);
        uint256 a = EF5.unwrap(KoalaBear5.pack(a0, a1, a2, a3, a4));
        unchecked {
            assert((a & MASK_02) == uint256(a0) + (uint256(a2) << 96));
            assert(((a >> 48) & MASK_02) == uint256(a1) + (uint256(a3) << 96));
            assert((a >> 192) == a4);
        }
    }

    /// @notice Proves `x << 96 == x * K` and `x << 192 == x * K * K` (K = 2^96) for all `x`, mod 2^256.
    function check_mulKernel_shift(uint256 x, uint256 k) public pure {
        vm.assume(k == 1 << 96);
        unchecked {
            assert((x << 96) == x * k);
            assert((x << 192) == x * k * k);
        }
    }

    /// @notice Proves the EVM product of two blocks `x0 + x2 * K` and `y0 + y2 * K` (K = 2^96), and the sum
    ///         of two such products, is the lane form of the block convolution, mod 2^256 for all inputs.
    function check_mulKernel_blockProduct(
        uint256 x0,
        uint256 x2,
        uint256 y0,
        uint256 y2,
        uint256 u0,
        uint256 u2,
        uint256 v0,
        uint256 v2,
        uint256 k
    ) public pure {
        vm.assume(k == 1 << 96);
        unchecked {
            uint256 xy = (x0 + x2 * k) * (y0 + y2 * k);
            assert(xy == x0 * y0 + (x0 * y2 + x2 * y0) * k + x2 * y2 * k * k);
            uint256 uv = (u0 + u2 * k) * (v0 + v2 * k);
            assert(
                xy + uv
                    == (x0 * y0 + u0 * v0) + (x0 * y2 + x2 * y0 + u0 * v2 + u2 * v0) * k + (x2 * y2 + u2 * v2) * k * k
            );
        }
    }

    /// @notice Proves the EVM product of a block `x0 + x2 * K` (K = 2^96) with a scalar, in either operand
    ///         order, and the sum of two such products, is the lane form, mod 2^256 for all inputs.
    function check_mulKernel_blockScalar(
        uint256 x0,
        uint256 x2,
        uint256 s,
        uint256 y0,
        uint256 y2,
        uint256 t,
        uint256 k
    ) public pure {
        vm.assume(k == 1 << 96);
        unchecked {
            assert((x0 + x2 * k) * s + t * (y0 + y2 * k) == (x0 * s + t * y0) + (x2 * s + t * y2) * k);
        }
    }

    /// @notice Proves every scalar product of canonical base-field elements is at most `(P-1)^2 < 2^62`.
    function check_mulKernel_productBound(uint32 x, uint32 y) public pure {
        vm.assume(x < P && y < P);
        unchecked {
            assert(uint256(x) * y <= (P - 1) * (P - 1));
        }
    }

    /// @notice Proves the kernel's lane extraction recovers `c0..c7` exactly from the lane forms of the
    ///         block products, for all products `pij = a_i * b_j <= (P-1)^2`.
    function check_mulKernel_laneExtract(
        uint256 p00,
        uint256 p01,
        uint256 p02,
        uint256 p03,
        uint256 p04,
        uint256 p10,
        uint256 p11,
        uint256 p12,
        uint256 p13,
        uint256 p14,
        uint256 p20,
        uint256 p21,
        uint256 p22,
        uint256 p23,
        uint256 p24,
        uint256 p30,
        uint256 p31,
        uint256 p32,
        uint256 p33,
        uint256 p34,
        uint256 p40,
        uint256 p41,
        uint256 p42,
        uint256 p43
    ) public pure {
        uint256 q = (P - 1) * (P - 1);
        vm.assume(p00 <= q && p01 <= q && p02 <= q && p03 <= q && p04 <= q);
        vm.assume(p10 <= q && p11 <= q && p12 <= q && p13 <= q && p14 <= q);
        vm.assume(p20 <= q && p21 <= q && p22 <= q && p23 <= q && p24 <= q);
        vm.assume(p30 <= q && p31 <= q && p32 <= q && p33 <= q && p34 <= q);
        vm.assume(p40 <= q && p41 <= q && p42 <= q && p43 <= q);
        unchecked {
            // Lane forms of `ae*be`, `ao*bo`, `ae*bo + ao*be`, `ae*b4 + a4*be`, `ao*b4 + a4*bo`.
            uint256 ee = p00 + ((p02 + p20) << 96) + (p22 << 192);
            uint256 oo = p11 + ((p13 + p31) << 96) + (p33 << 192);
            uint256 eo = (p01 + p10) + ((p03 + p21 + p12 + p30) << 96) + ((p23 + p32) << 192);
            uint256 e4 = (p04 + p40) + ((p24 + p42) << 96);
            uint256 o4 = (p14 + p41) + ((p34 + p43) << 96);
            // Kernel extraction, as in `KoalaBear5.mul`.
            uint256 c24 = ((ee >> 96) + oo) + ((e4 & M96) << 96);
            assert((ee & M96) == p00);
            assert((eo & M96) == p01 + p10);
            assert((c24 & M96) == p02 + p11 + p20);
            assert(((eo >> 96) & M96) == p03 + p12 + p21 + p30);
            assert(((c24 >> 96) & M96) == p04 + p13 + p22 + p31 + p40);
            assert((eo >> 192) + (o4 & M96) == p14 + p23 + p32 + p41);
            assert((oo >> 192) + (e4 >> 96) == p24 + p33 + p42);
            assert((o4 >> 96) == p34 + p43);
        }
    }
}
