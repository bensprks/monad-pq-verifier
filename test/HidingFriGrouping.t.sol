// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {HidingFriCore} from "../src/pcs/HidingFriCore.sol";

/// @notice Exposes `HidingFriCore._computeReducedOpenings` on caller-supplied claims, rows and query positions.
contract ReducedOpeningsHarness is HidingFriCore {
    constructor(Config memory cfg) HidingFriCore(cfg) {}

    /// @param claims per (batch, point) pair, the `publicWidth * 20` bytes of claimed values.
    /// @param rands per pair, the `5 * 20` bytes of random-codeword values.
    /// @param rows per query, every batch's `(publicWidth + 5) * 4`-byte row, in batch order.
    /// @param rev per query, the bit-reversed LDE index (`x = 3 * g^rev`).
    function reduced(
        EF5 alpha,
        EF5[] memory openZ,
        bytes calldata claims,
        bytes calldata rands,
        bytes calldata rows,
        uint256[] memory rev
    ) external view returns (EF5[] memory) {
        uint256 nPts = totalOpenPoints;
        uint256 nb = numBatches;
        uint256 nq = numQueries;
        uint256[] memory claimValOff = new uint256[](nPts);
        uint256[] memory randValOff = new uint256[](nPts);
        uint256[] memory rowBase = new uint256[](nb);
        uint256[] memory rowStride = new uint256[](nb);
        uint256 cOff = _off(claims);
        uint256 rOff = _off(rows);
        uint256 randsOff = _off(rands);
        uint256 pt = 0;
        uint256 leaf = 0;
        for (uint256 b = 0; b < nb; ++b) {
            for (uint256 p = 0; p < _batchPoints(b); ++p) {
                claimValOff[pt] = cOff;
                randValOff[pt] = randsOff + pt * 100;
                cOff += _publicWidth(b) * 20;
                ++pt;
            }
            rowBase[b] = rOff + leaf;
            leaf += (_publicWidth(b) + 5) * 4;
        }
        for (uint256 b = 0; b < nb; ++b) {
            rowStride[b] = leaf;
        }
        require(cOff == _off(claims) + claims.length && rands.length == nPts * 100 && rows.length == nq * leaf);
        require(rev.length == nq);

        Queries memory qs;
        qs.slot = new uint256[](nq);
        for (uint256 j = 0; j < nq; ++j) {
            qs.slot[j] = j;
        }
        qs.rev = rev;
        qs.val = new EF5[](nq);
        qs.powTable = _buildPowTable(logLdeHeight);
        _computeReducedOpenings(alpha, openZ, claimValOff, randValOff, qs, rowBase, rowStride);
        return qs.val;
    }

    function _off(bytes calldata data) private pure returns (uint256 o) {
        assembly ("memory-safe") {
            o := data.offset
        }
    }
}

/// @title HidingFriGroupingTest
/// @notice Differential fuzzing of the distinct-point grouping in `_computeReducedOpenings` against a naive
///         per-(batch, point) reference `sum_p (S_p - a_p B_b(x)) / (z_p - x)` with one extension inversion per
///         term, over random layouts whose opening points mix shared, distinct and repeated-in-one-batch points.
contract HidingFriGroupingTest is Test {
    using KoalaBear5 for EF5;

    uint256 private constant P = 0x7f000001;
    uint256 private constant LOG_LDE = 5; // logTraceHeight 3 + 1 + logBlowup 1

    struct Case {
        uint256[] widths;
        uint256[] points;
        EF5 alpha;
        EF5[] openZ;
        bytes claims;
        bytes rands;
        bytes rows;
        uint256[] rev;
    }

    function _rand(uint256 seed, uint256 i) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, i)));
    }

    function _elem(uint256 seed, uint256 i) private pure returns (uint256) {
        return _rand(seed, i) % P;
    }

    function _ef(uint256 seed, uint256 i) private pure returns (EF5) {
        return KoalaBear5.pack(
            _elem(seed, 5 * i),
            _elem(seed, 5 * i + 1),
            _elem(seed, 5 * i + 2),
            _elem(seed, 5 * i + 3),
            _elem(seed, 5 * i + 4)
        );
    }

    function _le4(uint256 v) private pure returns (bytes memory) {
        return abi.encodePacked(uint8(v), uint8(v >> 8), uint8(v >> 16), uint8(v >> 24));
    }

    function _le4At(bytes memory buf, uint256 off) private pure returns (uint256) {
        return uint256(uint8(buf[off])) | (uint256(uint8(buf[off + 1])) << 8) | (uint256(uint8(buf[off + 2])) << 16)
            | (uint256(uint8(buf[off + 3])) << 24);
    }

    /// @dev Raw words are used as field elements (the verifier keeps them in Montgomery form throughout).
    function _efAt(bytes memory buf, uint256 off) private pure returns (EF5) {
        return KoalaBear5.pack(
            _le4At(buf, off), _le4At(buf, off + 4), _le4At(buf, off + 8), _le4At(buf, off + 12), _le4At(buf, off + 16)
        );
    }

    function _randomBytes(uint256 seed, uint256 tag, uint256 nElems) private pure returns (bytes memory out) {
        for (uint256 i = 0; i < nElems; ++i) {
            out = bytes.concat(out, _le4(_elem(seed, (tag << 32) | i)));
        }
    }

    /// @dev Pool point `i` is a random base point plus `i * X^l` for one random limb `l`: distinct pool points
    ///      differ in a single limb, so grouping on anything less than the full EF5 value merges them.
    function _poolPoint(uint256 seed, uint256 i) private pure returns (EF5) {
        uint256 l = _rand(seed, 4) % 5;
        return _ef(seed, 200).add(EF5.wrap(i << (48 * l)));
    }

    /// @dev `pool` distinct random points; each pair takes `pool[assign]`, so points repeat across and within batches.
    function _case(uint256 seed) private pure returns (Case memory c) {
        uint256 nb = 1 + _rand(seed, 1) % 4;
        uint256 poolSize = 1 + _rand(seed, 2) % 12;
        uint256 nq = 1 + _rand(seed, 3) % 4;
        c.widths = new uint256[](nb);
        c.points = new uint256[](nb);
        uint256 nPts = 0;
        uint256 claimElems = 0;
        uint256 leafElems = 0;
        for (uint256 b = 0; b < nb; ++b) {
            c.widths[b] = 1 + _rand(seed, 10 + b) % 6;
            c.points[b] = 1 + _rand(seed, 20 + b) % 3;
            nPts += c.points[b];
            claimElems += c.points[b] * c.widths[b] * 5;
            leafElems += c.widths[b] + 5;
        }
        c.alpha = _ef(seed, 100);
        c.openZ = new EF5[](nPts);
        for (uint256 p = 0; p < nPts; ++p) {
            c.openZ[p] = _poolPoint(seed, _rand(seed, 300 + p) % poolSize);
        }
        c.claims = _randomBytes(seed, 1, claimElems);
        c.rands = _randomBytes(seed, 2, nPts * 25);
        c.rows = _randomBytes(seed, 3, nq * leafElems);
        c.rev = new uint256[](nq);
        for (uint256 j = 0; j < nq; ++j) {
            c.rev[j] = _rand(seed, 400 + j) % (1 << LOG_LDE);
        }
    }

    function _harness(Case memory c) private returns (ReducedOpeningsHarness) {
        uint256[] memory groups = new uint256[](1);
        groups[0] = c.widths.length;
        uint256[] memory arities = new uint256[](2);
        arities[0] = 2;
        arities[1] = 2;
        return new ReducedOpeningsHarness(
            HidingFriCore.Config({
                logTraceHeight: 3,
                logBlowup: 1,
                logFinalPolyLen: 0,
                numQueries: c.rev.length,
                batchPowBits: 0,
                commitPowBits: 0,
                queryPowBits: 0,
                publicWidths: c.widths,
                numPoints: c.points,
                matricesPerCommitment: groups,
                logArities: arities,
                pcsSeed: "",
                friSeed: ""
            })
        );
    }

    function _pow(EF5 a, uint256 e) private pure returns (EF5 r) {
        r = KoalaBear5.ONE;
        for (uint256 i = 0; i < e; ++i) {
            r = r.mul(a);
        }
    }

    /// @dev Naive reference: one term and one extension inversion per (batch, point) pair.
    function _reference(Case memory c) private pure returns (EF5[] memory out) {
        uint256 nq = c.rev.length;
        uint256 g5 = KoalaBear5.powBase(0x6ac49f88, 1 << (24 - LOG_LDE)); // g_24^(2^19) = g_5
        out = new EF5[](nq);
        uint256 leafBytes = 0;
        for (uint256 b = 0; b < c.widths.length; ++b) {
            leafBytes += (c.widths[b] + 5) * 4;
        }
        for (uint256 j = 0; j < nq; ++j) {
            EF5 x = EF5.wrap(mulmod(3, KoalaBear5.powBase(g5, c.rev[j]), P));
            EF5 ro = KoalaBear5.ZERO;
            uint256 off = 0; // alpha exponent of the current pair
            uint256 pt = 0;
            uint256 cOff = 0;
            uint256 rowOff = j * leafBytes;
            for (uint256 b = 0; b < c.widths.length; ++b) {
                uint256 w = c.widths[b];
                EF5 bRow = KoalaBear5.ZERO;
                for (uint256 i = 0; i < w + 5; ++i) {
                    bRow = bRow.add(_pow(c.alpha, i).mul(EF5.wrap(_le4At(c.rows, rowOff + 4 * i))));
                }
                for (uint256 p = 0; p < c.points[b]; ++p) {
                    EF5 s = KoalaBear5.ZERO;
                    for (uint256 i = 0; i < w; ++i) {
                        s = s.add(_pow(c.alpha, i).mul(_efAt(c.claims, cOff + 20 * i)));
                    }
                    for (uint256 k = 0; k < 5; ++k) {
                        s = s.add(_pow(c.alpha, w + k).mul(_efAt(c.rands, pt * 100 + 20 * k)));
                    }
                    EF5 a = _pow(c.alpha, off);
                    ro = ro.add(a.mul(s.sub(bRow)).mul(c.openZ[pt].sub(x).inv()));
                    off += w + 5;
                    cOff += 20 * w;
                    ++pt;
                }
                rowOff += (w + 5) * 4;
            }
            out[j] = ro;
        }
    }

    function _check(Case memory c) private {
        ReducedOpeningsHarness h = _harness(c);
        EF5[] memory got = h.reduced(c.alpha, c.openZ, c.claims, c.rands, c.rows, c.rev);
        EF5[] memory want = _reference(c);
        for (uint256 j = 0; j < want.length; ++j) {
            assertEq(EF5.unwrap(got[j]), EF5.unwrap(want[j]), "reduced opening");
        }
    }

    function testFuzz_GroupedMatchesPerPairReference(uint256 seed) public {
        _check(_case(seed));
    }

    /// @notice Two batches opened at `[z0, z1, z0]` and `[z1]`: a point repeated inside one batch, a point
    ///         shared across batches, and both at once.
    function test_RepeatedAndSharedPoints() public {
        Case memory c = _case(7);
        c.widths = new uint256[](2);
        c.points = new uint256[](2);
        c.widths[0] = 3;
        c.widths[1] = 2;
        c.points[0] = 3;
        c.points[1] = 1;
        c.openZ = new EF5[](4);
        c.openZ[0] = _poolPoint(7, 0);
        c.openZ[1] = _poolPoint(7, 1);
        c.openZ[2] = c.openZ[0];
        c.openZ[3] = c.openZ[1];
        c.claims = _randomBytes(7, 1, (3 * 3 + 2) * 5);
        c.rands = _randomBytes(7, 2, 4 * 25);
        c.rows = _randomBytes(7, 3, c.rev.length * (8 + 7));
        _check(c);
    }

    /// @notice `D_z(x) = 0` must still reject when the colliding point is shared by several pairs.
    function test_RejectsSharedPointEqualToQueriedLdePoint() public {
        Case memory c = _case(11);
        uint256 g5 = KoalaBear5.powBase(0x6ac49f88, 1 << (24 - LOG_LDE));
        EF5 x0 = EF5.wrap(mulmod(3, KoalaBear5.powBase(g5, c.rev[0]), P));
        for (uint256 p = 0; p < c.openZ.length; ++p) {
            if (p % 2 == 0) c.openZ[p] = x0;
        }
        ReducedOpeningsHarness h = _harness(c);
        vm.expectRevert(bytes4(0x09bde339));
        h.reduced(c.alpha, c.openZ, c.claims, c.rands, c.rows, c.rev);
    }
}
