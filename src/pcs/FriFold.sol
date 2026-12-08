// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5, M32, M48, M85, M128, PL48, BS8, BS16} from "../fields/KoalaBear5.sol";

/// @title FriFold
/// @notice Plonky3 `fold_row` for FRI fold arities 2, 4 and 8 over `KoalaBear^5`, with every product by
///         a power of the round challenge `beta` done through precomputed multiplication matrices
///         (`KoalaBear5.storeMat`) and one lazy reduction per fold.
library FriFold {
    uint256 private constant P = 0x7f000001; // KoalaBear5.P (a literal so inline assembly can use it)

    // Exact KoalaBear constants for Plonky3 `fold_row` (arities 2, 4, 8).
    uint256 private constant INV2 = 0x3f800001;
    uint256 private constant INV4 = 0x5f400001;
    uint256 private constant INV8 = 0x6f200001;
    uint256 private constant FOURTH_ROOT_INV = 0x00feffff; // -g_2 mod P
    uint256 private constant NEG_G3_CUBE = 0x67b1c9b1; // -(g_3^3) mod P
    uint256 private constant NEG_G3 = 0x16cd01b7; // -g_3 mod P

    /// @dev Stores `storeMat(beta^i)` at `mats + 320 (i - 1)` for `1 <= i < arity`.
    function storeMats(uint256 mats, EF5 beta, uint256 arity) internal pure {
        EF5 bp = beta;
        for (uint256 i = 1; i < arity;) {
            KoalaBear5.storeMat(mats + 320 * (i - 1), bp);
            if (i + 1 < arity) bp = KoalaBear5.mul(bp, beta);
            unchecked {
                ++i;
            }
        }
    }

    /// @dev Plonky3 `fold_row`: folds the opened row at `rowPtr` (`2^logArity` little-endian Montgomery EF5
    ///      values) at `beta`, with `s = g_n^(-rev(groupIdx))` and `mats` from `storeMats(beta)`. With
    ///      `c = ifft(row)` (unscaled butterflies), the fold is `sum_i c_i (beta s)^i / 2^logArity`
    ///      `= sum_i beta^i (c_i s^i / 2^logArity)`: each `c_i` is scaled lane-wise by `s^i / 2^logArity` and
    ///      multiplied by `beta^i` through `mats`, the products are summed in one wide accumulator pair and
    ///      reduced once. The result is in Montgomery form because folding is F_p-linear in the row.
    ///      Bounds: butterflies skip reductions. Row lanes are `< P`; a subtraction adds a multiple of `P` per
    ///      lane at least the subtrahend's bound, so every `c_i` lane is `< 8P < 2^34` (no carry between 48-bit
    ///      lanes). Scaled lanes are canonical, so each wide lane sums at most `7 * 5 = 35` products `< 2^62`
    ///      plus one canonical `< P` term (`< 2^68 << 2^85`).
    ///      Requires `logArity` in `{1, 2, 3}` (the `default` branch executes arity 8).
    function foldRow(uint256 rowPtr, uint256 logArity, uint256 mats, uint256 s, uint256 cb)
        internal
        pure
        returns (EF5 r)
    {
        assembly ("memory-safe") {
            // 20 little-endian bytes at `p` as five 48-bit lanes (as `KoalaBear5.readMemMontLE`).
            function rd(p) -> e {
                let w := mload(p)
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                e := or(
                    or(or(shr(224, w), shl(48, and(shr(192, w), M32))), shl(96, and(shr(160, w), M32))),
                    or(shl(144, and(shr(128, w), M32)), shl(192, and(shr(96, w), M32)))
                )
            }
            // Lane-wise `a * c mod P` for lanes `< 2^48`.
            function mb(a, c) -> e {
                e := or(
                    or(
                        or(mulmod(and(a, M48), c, P), shl(48, mulmod(and(shr(48, a), M48), c, P))),
                        shl(96, mulmod(and(shr(96, a), M48), c, P))
                    ),
                    or(shl(144, mulmod(and(shr(144, a), M48), c, P)), shl(192, mulmod(shr(192, a), c, P)))
                )
            }
            // Unscaled 4-point inverse FFT of the 4 values at `p`: c0, c2 < 4P; c1, c3 < 3P.
            function ifft4(p) -> c0, c1, c2, c3 {
                let y0 := rd(p)
                let y1 := rd(add(p, 20))
                let a0 := add(y0, y1) // < 2P
                let a1 := sub(add(y0, PL48), y1) // < 2P
                let y2 := rd(add(p, 40))
                let y3 := rd(add(p, 60))
                let a2 := add(y2, y3) // < 2P
                let a3 := mb(sub(add(y2, PL48), y3), FOURTH_ROOT_INV) // < P
                c0 := add(a0, a2)
                c1 := add(a1, a3)
                c2 := sub(add(a0, shl(1, PL48)), a2)
                c3 := sub(add(a1, PL48), a3)
            }

            let sig := INV2
            switch logArity
            case 1 {
                let y0 := rd(rowPtr)
                let y1 := rd(add(rowPtr, 20))
                mstore(cb, add(y0, y1)) // < 2P
                mstore(add(cb, 0x20), sub(add(y0, PL48), y1)) // < 2P
            }
            case 2 {
                sig := INV4
                let c0, c1, c2, c3 := ifft4(rowPtr)
                mstore(cb, c0)
                mstore(add(cb, 0x20), c1)
                mstore(add(cb, 0x40), c2)
                mstore(add(cb, 0x60), c3)
            }
            default {
                sig := INV8
                let b0, b1, b2, b3 := ifft4(rowPtr)
                let b4, b5, b6, b7 := ifft4(add(rowPtr, 80))
                let t1 := mb(b5, NEG_G3_CUBE)
                let t2 := mb(b6, FOURTH_ROOT_INV)
                let t3 := mb(b7, NEG_G3)
                mstore(cb, add(b0, b4)) // < 8P
                mstore(add(cb, 0x20), add(b1, t1)) // < 4P
                mstore(add(cb, 0x40), add(b2, t2)) // < 5P
                mstore(add(cb, 0x60), add(b3, t3)) // < 4P
                mstore(add(cb, 0x80), sub(add(b0, shl(2, PL48)), b4)) // < 8P
                mstore(add(cb, 0xa0), sub(add(b1, PL48), t1)) // < 4P
                mstore(add(cb, 0xc0), sub(add(b2, PL48), t2)) // < 5P
                mstore(add(cb, 0xe0), sub(add(b3, PL48), t3)) // < 4P
            }

            // i = 0: beta^0 = 1, so the scaled lanes go straight into the wide accumulators.
            let c := mload(cb)
            let w0 :=
                or(
                    or(mulmod(and(c, M48), sig, P), shl(85, mulmod(and(shr(48, c), M48), sig, P))),
                    shl(170, mulmod(and(shr(96, c), M48), sig, P))
                )
            let w1 := or(mulmod(and(shr(144, c), M48), sig, P), shl(128, mulmod(shr(192, c), sig, P)))
            let m := mats
            for {
                let cp := add(cb, 0x20)
                let cEnd := add(cb, shl(5, shl(logArity, 1)))
            } lt(cp, cEnd) { cp := add(cp, 0x20) } {
                sig := mulmod(sig, s, P)
                c := mload(cp)
                let d := mulmod(and(c, M48), sig, P)
                w0 := add(w0, mul(d, mload(m)))
                w1 := add(w1, mul(d, mload(add(m, 0x20))))
                d := mulmod(and(shr(48, c), M48), sig, P)
                w0 := add(w0, mul(d, mload(add(m, 0x40))))
                w1 := add(w1, mul(d, mload(add(m, 0x60))))
                d := mulmod(and(shr(96, c), M48), sig, P)
                w0 := add(w0, mul(d, mload(add(m, 0x80))))
                w1 := add(w1, mul(d, mload(add(m, 0xa0))))
                d := mulmod(and(shr(144, c), M48), sig, P)
                w0 := add(w0, mul(d, mload(add(m, 0xc0))))
                w1 := add(w1, mul(d, mload(add(m, 0xe0))))
                d := mulmod(shr(192, c), sig, P)
                w0 := add(w0, mul(d, mload(add(m, 0x100))))
                w1 := add(w1, mul(d, mload(add(m, 0x120))))
                m := add(m, 0x140)
            }
            r := or(
                or(or(mod(and(w0, M85), P), shl(48, mod(and(shr(85, w0), M85), P))), shl(96, mod(shr(170, w0), P))),
                or(shl(144, mod(and(w1, M128), P)), shl(192, mod(shr(128, w1), P)))
            )
        }
    }
}
