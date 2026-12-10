// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5, M32} from "../fields/KoalaBear5.sol";

/// @title BasePolyEval
/// @notice Evaluates polynomials with base-field coefficients at an extension point `y`: periodic-column
///         interpolants at `zeta^(N / period)` and limb/byte encodings at a challenge.
/// @dev Baby-step giant-step: the wide layouts of `y^0 .. y^(m-1)` are stored once (`powers`) and shared by
///      every polynomial evaluated at `y`; each block of `m` coefficients is then a lazy base-scalar dot
///      product (two multiplications per coefficient, one reduction per block), and blocks are combined by
///      Horner's rule in `y^m` through its multiplication matrix (`KoalaBear5.mulMat`). Coefficients are
///      canonical (`< P`), so every product lane is `< P^2 < 2^62` and a block of at most `2^20` of them sums
///      to `< 2^82`, below the 85-bit lanes of the wide layout.
library BasePolyEval {
    using KoalaBear5 for EF5;

    uint256 private constant P = 0x7f000001;
    uint256 private constant MAX_BLOCK = 1 << 20;

    /// @dev 0x41c918e6
    error InvalidBlockSize();
    /// @dev 0xb06b332b
    error NonCanonicalCoefficient();
    /// @dev 0xf211cdc8
    error InvalidCoefficientBytes();

    /// @notice Baby steps and giant step of one evaluation point.
    struct Powers {
        uint256 table; // memory: wide layouts of y^0 .. y^(m-1), two words each
        uint256 m;
        uint256 giant; // memory: `KoalaBear5.storeMat` of y^m
    }

    /// @notice Precomputes the powers of canonical `y` for blocks of `m` coefficients (`1 <= m <= 2^20`).
    function powers(EF5 y, uint256 m) internal pure returns (Powers memory t) {
        if (m == 0 || m > MAX_BLOCK) revert InvalidBlockSize();
        uint256 matY;
        uint256 table;
        uint256 giant;
        assembly ("memory-safe") {
            matY := mload(0x40)
            table := add(matY, 0x140)
            giant := add(table, shl(6, m))
            mstore(0x40, add(giant, 0x140))
        }
        KoalaBear5.storeMat(matY, y);
        EF5 ym = KoalaBear5.storePowersWide(matY, table, m);
        KoalaBear5.storeMat(giant, ym);
        t.table = table;
        t.m = m;
        t.giant = giant;
    }

    /// @notice `sum_i c_i y^i` for the canonical coefficients `c_0, c_1, ..` packed as big-endian 32-bit words.
    /// @dev Coefficients are not range-checked here: callers pass constants (generated code) that are canonical.
    function eval(Powers memory t, bytes memory coeffs) internal pure returns (EF5 r) {
        if (coeffs.length & 3 != 0) revert InvalidCoefficientBytes();
        uint256 n = coeffs.length >> 2;
        uint256 m = t.m;
        uint256 data;
        assembly ("memory-safe") {
            data := add(coeffs, 32)
        }
        for (uint256 hi = n; hi > 0;) {
            uint256 lo = hi > m ? hi - 1 - (hi - 1) % m : 0;
            if (hi != n) r = KoalaBear5.mulMat(t.giant, r);
            r = r.add(_dotPacked(t.table, data + 4 * lo, hi - lo));
            hi = lo;
        }
    }

    /// @notice `sum_i c_i y^i` by Horner's rule, for short polynomials where a table of powers does not pay off;
    ///         `coeffs` packs `c_0, c_1, ..` as in `eval` (at least one, canonical, not range-checked here).
    function horner(EF5 y, bytes memory coeffs) internal pure returns (EF5 r) {
        if (coeffs.length == 0 || coeffs.length & 3 != 0) revert InvalidCoefficientBytes();
        uint256 pos;
        uint256 data;
        assembly ("memory-safe") {
            data := add(coeffs, 32)
            pos := add(data, mload(coeffs))
            pos := sub(pos, 4)
            r := shr(224, mload(pos))
        }
        while (pos != data) {
            uint256 c;
            assembly ("memory-safe") {
                pos := sub(pos, 4)
                c := shr(224, mload(pos))
            }
            r = r.mul(y).add(EF5.wrap(c));
        }
    }

    /// @notice `sum_{i < n} a[from + i] * y^i`; reverts unless every coefficient read is canonical.
    function evalWords(Powers memory t, uint256[] memory a, uint256 from, uint256 n) internal pure returns (EF5 r) {
        uint256 m = t.m;
        if (from + n > a.length) revert NonCanonicalCoefficient();
        uint256 data;
        assembly ("memory-safe") {
            data := add(add(a, 32), shl(5, from))
        }
        for (uint256 hi = n; hi > 0;) {
            uint256 lo = hi > m ? hi - 1 - (hi - 1) % m : 0;
            if (hi != n) r = KoalaBear5.mulMat(t.giant, r);
            r = r.add(_dotWords(t.table, data + 32 * lo, hi - lo));
            hi = lo;
        }
    }

    /// @notice `y^k`.
    function pow(Powers memory t, uint256 k) internal pure returns (EF5 r) {
        uint256 m = t.m;
        uint256 pos = t.table + 64 * (k % m);
        uint256 w0;
        uint256 w1;
        assembly ("memory-safe") {
            w0 := mload(pos)
            w1 := mload(add(pos, 0x20))
        }
        r = KoalaBear5.fromWide(w0, w1);
        for (uint256 q = k / m; q > 0; --q) {
            r = KoalaBear5.mulMat(t.giant, r);
        }
    }

    /// @notice `sum_j e_j * inv[i_j]` for the terms `(i_j, e_j)` packed as a 16-bit index and a canonical
    ///         32-bit coefficient: one sparse periodic column, `(y^period - 1)` times this sum, given the batch
    ///         inverses `inv` of the `y - w^k` it reads.
    function sparse(EF5[] memory inv, bytes memory terms) internal pure returns (EF5 r) {
        if (terms.length % 6 != 0) revert InvalidCoefficientBytes();
        uint256 n = terms.length / 6;
        for (uint256 j = 0; j < n; ++j) {
            uint256 w;
            assembly ("memory-safe") {
                w := mload(add(add(terms, 32), mul(6, j)))
            }
            r = r.add(inv[w >> 240].mulBase((w >> 208) & 0xffffffff));
        }
    }

    /// @dev Lazy dot product of `n` packed big-endian coefficients at `data` with the first `n` table entries,
    ///      eight coefficients per word read.
    function _dotPacked(uint256 table, uint256 data, uint256 n) private pure returns (EF5 r) {
        uint256 acc0 = 0;
        uint256 acc1 = 0;
        assembly ("memory-safe") {
            for { let end := add(table, shl(9, shr(3, n))) } lt(table, end) { table := add(table, 0x200) } {
                let d := mload(data)
                data := add(data, 32)
                let c := shr(224, d)
                acc0 := add(acc0, mul(c, mload(table)))
                acc1 := add(acc1, mul(c, mload(add(table, 0x20))))
                c := and(shr(192, d), M32)
                acc0 := add(acc0, mul(c, mload(add(table, 0x40))))
                acc1 := add(acc1, mul(c, mload(add(table, 0x60))))
                c := and(shr(160, d), M32)
                acc0 := add(acc0, mul(c, mload(add(table, 0x80))))
                acc1 := add(acc1, mul(c, mload(add(table, 0xa0))))
                c := and(shr(128, d), M32)
                acc0 := add(acc0, mul(c, mload(add(table, 0xc0))))
                acc1 := add(acc1, mul(c, mload(add(table, 0xe0))))
                c := and(shr(96, d), M32)
                acc0 := add(acc0, mul(c, mload(add(table, 0x100))))
                acc1 := add(acc1, mul(c, mload(add(table, 0x120))))
                c := and(shr(64, d), M32)
                acc0 := add(acc0, mul(c, mload(add(table, 0x140))))
                acc1 := add(acc1, mul(c, mload(add(table, 0x160))))
                c := and(shr(32, d), M32)
                acc0 := add(acc0, mul(c, mload(add(table, 0x180))))
                acc1 := add(acc1, mul(c, mload(add(table, 0x1a0))))
                c := and(d, M32)
                acc0 := add(acc0, mul(c, mload(add(table, 0x1c0))))
                acc1 := add(acc1, mul(c, mload(add(table, 0x1e0))))
            }
            for { let end := add(table, shl(6, and(n, 7))) } lt(table, end) { table := add(table, 0x40) } {
                let c := shr(224, mload(data))
                acc0 := add(acc0, mul(c, mload(table)))
                acc1 := add(acc1, mul(c, mload(add(table, 0x20))))
                data := add(data, 4)
            }
        }
        r = KoalaBear5.fromWide(acc0, acc1);
    }

    /// @dev As `_dotPacked` over one 32-byte word per coefficient, each checked canonical.
    function _dotWords(uint256 table, uint256 data, uint256 n) private pure returns (EF5 r) {
        uint256 acc0 = 0;
        uint256 acc1 = 0;
        bool ok = true;
        assembly ("memory-safe") {
            for { let end := add(table, shl(6, n)) } lt(table, end) { table := add(table, 0x40) } {
                let c := mload(data)
                ok := and(ok, lt(c, P))
                acc0 := add(acc0, mul(c, mload(table)))
                acc1 := add(acc1, mul(c, mload(add(table, 0x20))))
                data := add(data, 0x20)
            }
        }
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (!ok) revert NonCanonicalCoefficient();
        r = KoalaBear5.fromWide(acc0, acc1);
    }
}
