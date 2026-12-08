// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";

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

    /// @notice Proves `FriFold`'s unreduced butterfly subtraction biases (arities 2, 4, 8) never
    ///         underflow, keep every lane `< 8P < 2^34` (no 48-bit cross-lane carry), and match
    ///         exact mod-`P` values over all canonical lane inputs `< P`.
    function check_friFold_butterflyBiases(
        uint32 y0,
        uint32 y1,
        uint32 y2,
        uint32 y3,
        uint32 y4,
        uint32 y5,
        uint32 y6,
        uint32 y7,
        uint32 a3_0,
        uint32 a3_1,
        uint32 t1,
        uint32 t2,
        uint32 t3
    ) public pure {
        vm.assume(y0 < P && y1 < P && y2 < P && y3 < P && y4 < P && y5 < P && y6 < P && y7 < P);
        vm.assume(a3_0 < P && a3_1 < P && t1 < P && t2 < P && t3 < P);

        // First 4-point butterfly (`ifft4` on y0..y3, with `a3_0 < P` the reduced twiddle product).
        uint256 a0 = uint256(y0) + uint256(y1);
        uint256 a1 = uint256(y0) + P - uint256(y1);
        uint256 a2 = uint256(y2) + uint256(y3);
        uint256 b0 = a0 + a2;
        uint256 b1 = a1 + uint256(a3_0);
        uint256 b2 = a0 + 2 * P - a2;
        uint256 b3 = a1 + P - uint256(a3_0);
        assert(a1 >= 1 && b2 >= 2 && b3 >= 2);
        assert(b0 < 4 * P && b1 < 3 * P && b2 < 4 * P && b3 < 3 * P);
        assert(b0 % P == addmod(addmod(y0, y1, P), addmod(y2, y3, P), P));
        assert(b1 % P == addmod(addmod(y0, P - y1, P), a3_0, P));
        assert(b2 % P == addmod(addmod(y0, y1, P), P - addmod(y2, y3, P), P));
        assert(b3 % P == addmod(addmod(y0, P - y1, P), P - a3_0, P));

        // Second 4-point butterfly (`ifft4` on y4..y7) and 8-point recombination with `t1, t2, t3 < P`.
        uint256 b4 = uint256(y4) + uint256(y5) + uint256(y6) + uint256(y7);
        uint256 c0 = b0 + b4;
        uint256 c1 = b1 + uint256(t1);
        uint256 c2 = b2 + uint256(t2);
        uint256 c3 = b3 + uint256(t3);
        uint256 c4 = b0 + 4 * P - b4;
        uint256 c5 = b1 + P - uint256(t1);
        uint256 c6 = b2 + P - uint256(t2);
        uint256 c7 = b3 + P - uint256(t3);
        assert(c4 >= 4 && c5 >= 2 && c6 >= 3 && c7 >= 2);
        assert(c0 < 8 * P && c1 < 4 * P && c2 < 5 * P && c3 < 4 * P);
        assert(c4 < 8 * P && c5 < 4 * P && c6 < 5 * P && c7 < 4 * P);
        assert(c4 % P == addmod(b0 % P, P - (b4 % P), P));
        assert(c5 % P == addmod(b1 % P, P - t1, P));
        assert(c6 % P == addmod(b2 % P, P - t2, P));
        assert(c7 % P == addmod(b3 % P, P - t3, P));
    }
}
