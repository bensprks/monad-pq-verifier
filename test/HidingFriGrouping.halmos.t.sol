// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5, M85, M128} from "../src/fields/KoalaBear5.sol";
import {HidingFriCore} from "../src/pcs/HidingFriCore.sol";
import {ReducedOpeningsHarness} from "./HidingFriGrouping.t.sol";

/// @title HidingFriGroupingSymbolicTest
/// @notice Halmos checks (`check_*`) for the distinct-point grouping in `HidingFriCore._computeReducedOpenings`:
///         exhaustive equivalence with the per-(batch, point) reference over every equality pattern of the opening
///         points on small layouts, and the lane bounds of its lazy wide sums.
/// @dev Run with `halmos --contract HidingFriGroupingSymbolicTest`. In the equivalence checks the symbolic inputs
///      are the point selectors and one limb index `l`: each pair's point is `base + sel * X^l`, `sel < 4`, chosen by
///      branching, so Halmos enumerates every equal/unequal pattern (shared across batches, repeated inside a batch,
///      all distinct) for points that differ in any single limb, with concrete arithmetic on each path. Grouping
///      depends on the points only through these equalities; the algebra it relies on (`a/d + b/d = (a + b)/d`)
///      holds for every value. The loop bound covers the grouping scans over at most four pairs.
/// @custom:halmos --loop 8
contract HidingFriGroupingSymbolicTest is Test {
    using KoalaBear5 for EF5;

    uint256 private constant P = 0x7f000001;
    uint256 private constant LOG_LDE = 5; // logTraceHeight 3 + 1 + logBlowup 1

    ReducedOpeningsHarness private h21; // widths [1, 2], points [2, 1]
    ReducedOpeningsHarness private h3; // widths [2], points [3]
    ReducedOpeningsHarness private h121; // widths [1, 1, 1], points [1, 2, 1]

    function setUp() public {
        h21 = _deploy(_arr(1, 2), _arr(2, 1));
        h3 = _deploy(_arr1(2), _arr1(3));
        uint256[] memory w = new uint256[](3);
        uint256[] memory np = new uint256[](3);
        (w[0], w[1], w[2]) = (1, 1, 1);
        (np[0], np[1], np[2]) = (1, 2, 1);
        h121 = _deploy(w, np);
    }

    function _arr(uint256 a, uint256 b) private pure returns (uint256[] memory r) {
        r = new uint256[](2);
        (r[0], r[1]) = (a, b);
    }

    function _arr1(uint256 a) private pure returns (uint256[] memory r) {
        r = new uint256[](1);
        r[0] = a;
    }

    function _deploy(uint256[] memory widths, uint256[] memory points) private returns (ReducedOpeningsHarness) {
        return new ReducedOpeningsHarness(
            HidingFriCore.Config({
                logTraceHeight: 3,
                logBlowup: 1,
                logFinalPolyLen: 0,
                numQueries: 1,
                batchPowBits: 0,
                commitPowBits: 0,
                queryPowBits: 0,
                publicWidths: widths,
                numPoints: points,
                matricesPerCommitment: _arr1(widths.length),
                logArities: _arr(2, 2),
                pcsSeed: "",
                friSeed: ""
            })
        );
    }

    /// @dev Deterministic canonical element `i` (no hashing, so every path stays concrete and cheap).
    function _elem(uint256 i) private pure returns (uint256) {
        return (0x1d3a5b79 + i * 0x2f6e2b1) % P;
    }

    function _ef(uint256 i) private pure returns (EF5) {
        return KoalaBear5.pack(_elem(5 * i), _elem(5 * i + 1), _elem(5 * i + 2), _elem(5 * i + 3), _elem(5 * i + 4));
    }

    function _le(uint256 tag, uint256 n) private pure returns (bytes memory out) {
        out = new bytes(4 * n);
        for (uint256 i = 0; i < n; ++i) {
            uint256 v = _elem((tag << 16) | i);
            for (uint256 k = 0; k < 4; ++k) {
                out[4 * i + k] = bytes1(uint8(v >> (8 * k)));
            }
        }
    }

    function _le4At(bytes memory buf, uint256 off) private pure returns (uint256) {
        return uint256(uint8(buf[off])) | (uint256(uint8(buf[off + 1])) << 8) | (uint256(uint8(buf[off + 2])) << 16)
            | (uint256(uint8(buf[off + 3])) << 24);
    }

    function _efAt(bytes memory buf, uint256 off) private pure returns (EF5) {
        return KoalaBear5.pack(
            _le4At(buf, off), _le4At(buf, off + 4), _le4At(buf, off + 8), _le4At(buf, off + 12), _le4At(buf, off + 16)
        );
    }

    /// @dev Point `base + sel * X^l` (`sel < 4`, `l < 5`), chosen by branching so each path is concrete.
    function _point(uint8 sel, uint8 l) private pure returns (EF5) {
        EF5 base = _ef(900);
        uint256 shift;
        if (l == 0) shift = 0;
        else if (l == 1) shift = 48;
        else if (l == 2) shift = 96;
        else if (l == 3) shift = 144;
        else shift = 192;
        if (sel == 0) return base;
        if (sel == 1) return base.add(EF5.wrap(uint256(1) << shift));
        if (sel == 2) return base.add(EF5.wrap(uint256(2) << shift));
        return base.add(EF5.wrap(uint256(3) << shift));
    }

    function _pow(EF5 a, uint256 e) private pure returns (EF5 r) {
        r = KoalaBear5.ONE;
        for (uint256 i = 0; i < e; ++i) {
            r = r.mul(a);
        }
    }

    /// @dev Per-pair reference `sum_p alpha^(off_p) (s_p - B_b(x)) / (z_p - x)` (one inversion per pair).
    function _reference(
        uint256[] memory widths,
        uint256[] memory points,
        EF5 alpha,
        EF5[] memory openZ,
        bytes memory claims,
        bytes memory rands,
        bytes memory rows,
        uint256 rev
    ) private pure returns (EF5 ro) {
        uint256 g5 = KoalaBear5.powBase(0x6ac49f88, 1 << (24 - LOG_LDE));
        EF5 x = EF5.wrap(mulmod(3, KoalaBear5.powBase(g5, rev), P));
        uint256 off = 0;
        uint256 pt = 0;
        uint256 cOff = 0;
        uint256 rowOff = 0;
        for (uint256 b = 0; b < widths.length; ++b) {
            uint256 w = widths[b];
            EF5 bRow = KoalaBear5.ZERO;
            for (uint256 i = 0; i < w + 5; ++i) {
                bRow = bRow.add(_pow(alpha, i).mul(EF5.wrap(_le4At(rows, rowOff + 4 * i))));
            }
            for (uint256 p = 0; p < points[b]; ++p) {
                EF5 s = KoalaBear5.ZERO;
                for (uint256 i = 0; i < w; ++i) {
                    s = s.add(_pow(alpha, i).mul(_efAt(claims, cOff + 20 * i)));
                }
                for (uint256 k = 0; k < 5; ++k) {
                    s = s.add(_pow(alpha, w + k).mul(_efAt(rands, pt * 100 + 20 * k)));
                }
                ro = ro.add(_pow(alpha, off).mul(s.sub(bRow)).mul(openZ[pt].sub(x).inv()));
                off += w + 5;
                cOff += 20 * w;
                ++pt;
            }
            rowOff += (w + 5) * 4;
        }
    }

    function _checkLayout(
        ReducedOpeningsHarness h,
        uint256[] memory widths,
        uint256[] memory points,
        uint8[] memory sel,
        uint8 l
    ) private view {
        uint256 claimElems = 0;
        uint256 leafElems = 0;
        for (uint256 b = 0; b < widths.length; ++b) {
            claimElems += points[b] * widths[b] * 5;
            leafElems += widths[b] + 5;
        }
        vm.assume(l < 5);
        EF5[] memory openZ = new EF5[](sel.length);
        // Restricted growth strings give one representative per equality partition.
        uint8 next;
        for (uint256 p = 0; p < sel.length; ++p) {
            vm.assume(sel[p] <= next);
            if (sel[p] == next) ++next;
            openZ[p] = _point(sel[p], l);
        }
        EF5 alpha = _ef(1);
        bytes memory claims = _le(2, claimElems);
        bytes memory rands = _le(3, sel.length * 25);
        bytes memory rows = _le(4, leafElems);
        uint256[] memory rev = new uint256[](1);
        rev[0] = 13;
        EF5[] memory got = h.reduced(alpha, openZ, claims, rands, rows, rev);
        EF5 want = _reference(widths, points, alpha, openZ, claims, rands, rows, rev[0]);
        assert(EF5.unwrap(got[0]) == EF5.unwrap(want));
    }

    /// @notice Two batches, three pairs `[z_a, z_b] [z_c]`: all 5 partitions, each limb.
    function check_groupedMatchesPerPair_21(uint8 s0, uint8 s1, uint8 s2, uint8 l) public view {
        uint8[] memory sel = new uint8[](3);
        (sel[0], sel[1], sel[2]) = (s0, s1, s2);
        _checkLayout(h21, _arr(1, 2), _arr(2, 1), sel, l);
    }

    /// @notice One batch opened at three points: every repetition pattern inside one batch, each limb.
    function check_groupedMatchesPerPair_3(uint8 s0, uint8 s1, uint8 s2, uint8 l) public view {
        uint8[] memory sel = new uint8[](3);
        (sel[0], sel[1], sel[2]) = (s0, s1, s2);
        _checkLayout(h3, _arr1(2), _arr1(3), sel, l);
    }

    /// @notice Three batches, four pairs `[z_a] [z_b, z_c] [z_d]`: all 15 partitions, each limb.
    function check_groupedMatchesPerPair_121(uint8 s0, uint8 s1, uint8 s2, uint8 s3, uint8 l) public view {
        uint256[] memory w = new uint256[](3);
        uint256[] memory np = new uint256[](3);
        (w[0], w[1], w[2]) = (1, 1, 1);
        (np[0], np[1], np[2]) = (1, 2, 1);
        uint8[] memory sel = new uint8[](4);
        (sel[0], sel[1], sel[2], sel[3]) = (s0, s1, s2, s3);
        _checkLayout(h121, w, np, sel, l);
    }

    /// @notice A stored wide coefficient (`storeWide` of a canonical EF5) times a canonical `t` has every lane equal
    ///         to the exact product `t * c_k < 2^62`, with nothing carried between lanes.
    function check_wideProductLanesExact(uint32 t, uint32 c0, uint32 c1, uint32 c2, uint32 c3, uint32 c4) public pure {
        vm.assume(t < P && c0 < P && c1 < P && c2 < P && c3 < P && c4 < P);
        uint256 buf;
        assembly ("memory-safe") {
            buf := mload(0x40)
            mstore(0x40, add(buf, 0x40))
        }
        KoalaBear5.storeWide(buf, KoalaBear5.pack(c0, c1, c2, c3, c4));
        uint256 lo;
        uint256 hi;
        assembly ("memory-safe") {
            lo := mul(t, mload(buf))
            hi := mul(t, mload(add(buf, 0x20)))
        }
        uint256 lim = uint256(1) << 62;
        assert((lo & M85) == uint256(t) * c0 && uint256(t) * c0 < lim);
        assert(((lo >> 85) & M85) == uint256(t) * c1 && uint256(t) * c1 < lim);
        assert((lo >> 170) == uint256(t) * c2 && uint256(t) * c2 < lim);
        assert((hi & M128) == uint256(t) * c3 && uint256(t) * c3 < lim);
        assert((hi >> 128) == uint256(t) * c4 && uint256(t) * c4 < lim);
    }

    /// @notice The per-query sums of `_computeReducedOpenings` add `5 * nZ` products into a `U` lane and
    ///         `5 * (distinct points of one batch)` into a `V` lane. With the constructor's limits
    ///         (`<= 16` batches, `<= 255` points each) both stay `< 2^77 < 2^85`, so the lanes never carry.
    function check_deepSumLaneBound() public pure {
        uint256 maxProduct = (P - 1) * (P - 1);
        uint256 uTerms = 5 * 16 * 255;
        uint256 vTerms = 5 * 255;
        assert(uTerms * maxProduct < uint256(1) << 77);
        assert(vTerms * maxProduct < uint256(1) << 77);
    }
}
