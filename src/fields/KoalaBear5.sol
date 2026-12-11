// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(require-revert-in-loop)
// Bounded canonical-check and batch-inversion loops intentionally revert on invalid elements.
/// @notice Packed quintic extension element in KoalaBear^5 = F_p[X] / (X^5 + X^2 - 1).
/// @dev Coefficient `i` (0..4) occupies bits `[48*i, 48*i + 31]` in canonical form `< P`.
///      Top 17 bits of each 48-bit lane are always zero, giving headroom for branchless SWAR add/sub.
type EF5 is uint256;

// Lane-layout constants, at file level so inline assembly in other units can import them.
uint256 constant M32 = 0xffffffff;
uint256 constant M48 = 0xffffffffffff;
// P in each 48-bit lane.
uint256 constant PL48 = 0x00007f000001_00007f000001_00007f000001_00007f000001_00007f000001;
// SWAR byte-swap masks for reversing byte order within each of 8 packed 32-bit lanes.
uint256 constant BS8 = 0x00ff00ff00ff00ff_00ff00ff00ff00ff_00ff00ff00ff00ff_00ff00ff00ff00ff;
uint256 constant BS16 = 0x0000ffff0000ffff_0000ffff0000ffff_0000ffff0000ffff_0000ffff0000ffff;
// Wide (unreduced) layout of an EF5 element for lazy products with base-field scalars:
// word 0 = c0 | c1 << 85 | c2 << 170, word 1 = c3 | c4 << 128.
uint256 constant M85 = 0x1fffffffffffffffffffff; // 2^85 - 1
uint256 constant M128 = 0xffffffffffffffffffffffffffffffff;
// Even/odd 96-bit lane layout: lanes 0 and 2 of a packed EF5 (bits [0, 47] and [96, 143]).
uint256 constant MASK_02 = 0xffffffffffff000000000000ffffffffffff;
uint256 constant M96 = 0xffffffffffffffffffffffff;

/// @title KoalaBear5
/// @notice Minimal, gas-optimized KoalaBear (p = 2^31 - 2^24 + 1) and quintic extension arithmetic
///         plus branchless SWAR canonical range checks for Plonky3 Hiding FRI verification on Monad.
/// @dev Matches Plonky3's `QuinticTrinomialExtensionField<KoalaBear>` (irreducible X^5 + X^2 - 1).
library KoalaBear5 {
    error NonCanonicalFieldElement();
    error DivisionByZero();

    /// @notice KoalaBear prime: p = 2^31 - 2^24 + 1 = 2,130,706,433.
    uint256 internal constant P = 0x7f000001;

    /// @notice Montgomery radix R = 2^32 mod P (for encoding canonical values to Plonky3 wire format).
    uint256 internal constant R = 0x01fffffe;

    /// @notice Inverse of Montgomery radix R = 2^32 mod P (for Plonky3 wire format).
    uint256 internal constant R_INV = 0x3f010000; // (2^32)^(-1) mod P

    /// @notice Multiplicative generator of F_p* (`KoalaBear::GENERATOR = 3`).
    uint256 internal constant GENERATOR = 3;

    /// @notice Multiplicative identity in EF5: 1 + 0*X + ... + 0*X^4.
    EF5 internal constant ONE = EF5.wrap(1);
    /// @notice Additive identity in EF5.
    EF5 internal constant ZERO = EF5.wrap(0);

    // SWAR constants for 5-coefficient arithmetic in 48-bit lanes.
    uint256 private constant ADJ48 = 0x000080ffffff_000080ffffff_000080ffffff_000080ffffff_000080ffffff; // (2^32 - P) in each 48b lane
    uint256 private constant LSB48 = 0x000000000001_000000000001_000000000001_000000000001_000000000001;
    uint256 private constant BIAS = 0x7f0000010000000000; // P << 40: multiple of P strictly exceeding 4*(P-1)^2
    uint256 private constant M192 = 0xffffffffffffffffffffffffffffffffffffffffffffffff; // lanes 0..3

    // 32-bit SWAR canonical range-check masks (8 big-endian u32s per EVM word).
    uint256 private constant EM32 = 0x00000000ffffffff_00000000ffffffff_00000000ffffffff_00000000ffffffff;
    uint256 private constant CE32 = 0x0000000080ffffff_0000000080ffffff_0000000080ffffff_0000000080ffffff;
    uint256 private constant CM32 = 0x0000000100000000_0000000100000000_0000000100000000_0000000100000000;

    // SWAR masks for rotating each of 8 packed 32-bit lanes right by 8 bits.
    uint256 private constant ROT_LO = 0x00ffffff00ffffff_00ffffff00ffffff_00ffffff00ffffff_00ffffff00ffffff;
    uint256 private constant ROT_HI = 0x000000ff000000ff_000000ff000000ff_000000ff000000ff_000000ff000000ff;

    /// @notice Packs five canonical base-field coefficients (< P) into an EF5 element.
    function pack(uint256 c0, uint256 c1, uint256 c2, uint256 c3, uint256 c4) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            if iszero(and(and(and(lt(c0, P), lt(c1, P)), and(lt(c2, P), lt(c3, P))), lt(c4, P))) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            r := or(or(or(c0, shl(48, c1)), or(shl(96, c2), shl(144, c3))), shl(192, c4))
        }
    }

    /// @notice Unpacks an EF5 element into its five canonical base-field coefficients.
    function unpack(EF5 a) internal pure returns (uint256 c0, uint256 c1, uint256 c2, uint256 c3, uint256 c4) {
        assembly ("memory-safe") {
            c0 := and(a, M48)
            c1 := and(shr(48, a), M48)
            c2 := and(shr(96, a), M48)
            c3 := and(shr(144, a), M48)
            c4 := shr(192, a)
        }
    }

    /// @notice Returns true iff every lane of `a` is canonical (`< P`) and no stray bits are set.
    function isCanonical(EF5 a) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            let c0 := and(a, M48)
            let c1 := and(shr(48, a), M48)
            let c2 := and(shr(96, a), M48)
            let c3 := and(shr(144, a), M48)
            let c4 := shr(192, a)
            ok := and(and(and(lt(c0, P), lt(c1, P)), and(lt(c2, P), lt(c3, P))), lt(c4, P))
        }
    }

    /// @notice Branchless SWAR check that all 8 packed big-endian u32s in `word` are `< P`.
    function isCanonicalWord(uint256 word) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            let bad := or(add(and(word, EM32), CE32), add(and(shr(32, word), EM32), CE32))
            ok := iszero(and(bad, CM32))
        }
    }

    /// @notice Reverses byte order inside each of the 8 packed 32-bit lanes of `w`.
    function bswap32Lanes(uint256 w) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
            r := or(shl(16, and(r, BS16)), and(shr(16, r), BS16))
        }
    }

    /// @notice Verifies every 4-byte little-endian KoalaBear element in `calldata[offset : offset + len]` is `< P`.
    /// @dev Reverts with `NonCanonicalFieldElement()` if `len` is not a multiple of 4 or any lane is `>= P`.
    ///      A little-endian lane read big-endian is `y = b0 b1 b2 b3` (b3 = most significant byte of the value
    ///      `x`). Rotating `y` right by 8 bits gives `b3 << 24 | L`, where `L` holds the other three bytes of `x`
    ///      in another order, so `L == 0` iff they are all zero. Since `P = 0x7f << 24 | 1`, `x >= P` iff
    ///      `b3 > 0x7f` or (`b3 == 0x7f` and `L != 0`) iff `rot8(y) >= P`: one rotation replaces the byte swap.
    function checkCalldataFieldsLE(uint256 offset, uint256 len) internal pure {
        assembly ("memory-safe") {
            if and(len, 3) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            let bad := 0
            let tail := and(len, 31)
            let end := add(offset, sub(len, tail))
            let p := offset
            // Two words per iteration, then at most one more full word.
            for { let end2 := add(offset, and(len, not(63))) } lt(p, end2) { p := add(p, 64) } {
                let w := calldataload(p)
                w := or(and(shr(8, w), ROT_LO), shl(24, and(w, ROT_HI)))
                let v := calldataload(add(p, 32))
                v := or(and(shr(8, v), ROT_LO), shl(24, and(v, ROT_HI)))
                bad := or(
                    bad,
                    or(
                        or(add(and(w, EM32), CE32), add(and(shr(32, w), EM32), CE32)),
                        or(add(and(v, EM32), CE32), add(and(shr(32, v), EM32), CE32))
                    )
                )
            }
            if lt(p, end) {
                let w := calldataload(p)
                w := or(and(shr(8, w), ROT_LO), shl(24, and(w, ROT_HI)))
                bad := or(bad, or(add(and(w, EM32), CE32), add(and(shr(32, w), EM32), CE32)))
            }
            if tail {
                // Zero the bytes past `len`; zero lanes are canonical.
                let w := and(calldataload(end), not(shr(shl(3, tail), not(0))))
                w := or(and(shr(8, w), ROT_LO), shl(24, and(w, ROT_HI)))
                bad := or(bad, or(add(and(w, EM32), CE32), add(and(shr(32, w), EM32), CE32)))
            }
            if and(bad, CM32) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
        }
    }

    /// @notice Rotates each of the 8 packed 32-bit lanes of `w` right by 8 bits (see `checkCalldataFieldsLE`).
    function rot8Lanes(uint256 w) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(and(shr(8, w), ROT_LO), shl(24, and(w, ROT_HI)))
        }
    }

    /// @notice Reads 20 bytes of little-endian Plonky3 Montgomery values from `calldata[offset]` as the EF5
    ///         element `R * x` (no conversion, no range check).
    /// @dev Callers must range-check the bytes first (`checkCalldataFieldsLE`). `x -> R * x` is F_p-linear, so
    ///      sums, base-field scalings and products with canonical elements of such values stay in this form.
    function readMontLE(uint256 offset) internal pure returns (EF5 e) {
        assembly ("memory-safe") {
            let w := calldataload(offset)
            w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
            w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
            e := or(
                or(or(shr(224, w), shl(48, and(shr(192, w), M32))), shl(96, and(shr(160, w), M32))),
                or(shl(144, and(shr(128, w), M32)), shl(192, and(shr(96, w), M32)))
            )
        }
    }

    /// @notice Reads 20 pre-validated little-endian Montgomery bytes from `calldata[offset]` and converts
    ///         them to canonical EF5 form (`m * R_INV mod P`) without repeating `< P` checks.
    /// @dev Callers MUST have validated `calldata[offset : offset + 20]` with `checkCalldataFieldsLE` first.
    function readCalldataCanonicalLE(uint256 offset) internal pure returns (EF5 e) {
        assembly ("memory-safe") {
            let w := calldataload(offset)
            w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
            w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
            let c0 := mulmod(shr(224, w), R_INV, P)
            let c1 := mulmod(and(shr(192, w), M32), R_INV, P)
            let c2 := mulmod(and(shr(160, w), M32), R_INV, P)
            let c3 := mulmod(and(shr(128, w), M32), R_INV, P)
            let c4 := mulmod(and(shr(96, w), M32), R_INV, P)
            e := or(or(or(c0, shl(48, c1)), shl(96, c2)), or(shl(144, c3), shl(192, c4)))
        }
    }

    /// @notice Memory counterpart of `readMontLE`: reads 20 little-endian bytes at `memPtr` without conversion.
    function readMemMontLE(uint256 memPtr) internal pure returns (EF5 e) {
        assembly ("memory-safe") {
            let w := mload(memPtr)
            w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
            w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
            e := or(
                or(or(shr(224, w), shl(48, and(shr(192, w), M32))), shl(96, and(shr(160, w), M32))),
                or(shl(144, and(shr(128, w), M32)), shl(192, and(shr(96, w), M32)))
            )
        }
    }

    /// @notice Writes the 5 coefficients of `a` as 20 little-endian bytes at `memPtr` (no conversion).
    /// @dev Writes 32 bytes (20 valid bytes + 12 trailing zero bytes); callers overwrite or stop at `+20`.
    function writeMemMontLE(uint256 memPtr, EF5 a) internal pure {
        assembly ("memory-safe") {
            let w :=
                or(
                    or(or(shl(224, and(a, M48)), shl(192, and(shr(48, a), M48))), shl(160, and(shr(96, a), M48))),
                    or(shl(128, and(shr(144, a), M48)), shl(96, shr(192, a)))
                )
            w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
            w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
            mstore(memPtr, w)
        }
    }

    /// @notice Stores the wide (unreduced dot-product) layout of canonical `a` at `memPtr` (2 words).
    function storeWide(uint256 memPtr, EF5 a) internal pure {
        assembly ("memory-safe") {
            mstore(memPtr, or(or(and(a, M48), shl(85, and(shr(48, a), M48))), shl(170, and(shr(96, a), M48))))
            mstore(add(memPtr, 0x20), or(and(shr(144, a), M48), shl(128, shr(192, a))))
        }
    }

    /// @notice Lazy dot product `sum_{i < n} a_i * v_i` of wide EF5 elements `a_i` (2 words each from
    ///         `widePtr`) with little-endian 32-bit scalars `v_i` packed at `calldata[cdOff + 4i]`.
    /// @dev Requires canonical `a_i` and `n <= 2^20`. Each product lane is `< P * 2^32 < 2^63`, so every
    ///      85- or 128-bit accumulator lane stays `< 2^83` without carries and is reduced once at the end.
    ///      Reads whole 32-byte words, so up to 28 bytes past the last scalar (ignored).
    function dotWideCalldataLE(uint256 widePtr, uint256 cdOff, uint256 n) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let acc0 := 0
            let acc1 := 0
            let wp := widePtr
            let full := and(n, not(7))
            let end := add(cdOff, shl(2, full))
            for { let p := cdOff } lt(p, end) { p := add(p, 32) } {
                let w := calldataload(p)
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                let v := shr(224, w)
                acc0 := add(acc0, mul(mload(wp), v))
                acc1 := add(acc1, mul(mload(add(wp, 0x20)), v))
                v := and(shr(192, w), M32)
                acc0 := add(acc0, mul(mload(add(wp, 0x40)), v))
                acc1 := add(acc1, mul(mload(add(wp, 0x60)), v))
                v := and(shr(160, w), M32)
                acc0 := add(acc0, mul(mload(add(wp, 0x80)), v))
                acc1 := add(acc1, mul(mload(add(wp, 0xa0)), v))
                v := and(shr(128, w), M32)
                acc0 := add(acc0, mul(mload(add(wp, 0xc0)), v))
                acc1 := add(acc1, mul(mload(add(wp, 0xe0)), v))
                v := and(shr(96, w), M32)
                acc0 := add(acc0, mul(mload(add(wp, 0x100)), v))
                acc1 := add(acc1, mul(mload(add(wp, 0x120)), v))
                v := and(shr(64, w), M32)
                acc0 := add(acc0, mul(mload(add(wp, 0x140)), v))
                acc1 := add(acc1, mul(mload(add(wp, 0x160)), v))
                v := and(shr(32, w), M32)
                acc0 := add(acc0, mul(mload(add(wp, 0x180)), v))
                acc1 := add(acc1, mul(mload(add(wp, 0x1a0)), v))
                v := and(w, M32)
                acc0 := add(acc0, mul(mload(add(wp, 0x1c0)), v))
                acc1 := add(acc1, mul(mload(add(wp, 0x1e0)), v))
                wp := add(wp, 0x200)
            }
            let rem := sub(n, full)
            if rem {
                let w := calldataload(end)
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                for { let sh := 224 } 1 { sh := sub(sh, 32) } {
                    let v := and(shr(sh, w), M32)
                    acc0 := add(acc0, mul(mload(wp), v))
                    acc1 := add(acc1, mul(mload(add(wp, 0x20)), v))
                    wp := add(wp, 0x40)
                    rem := sub(rem, 1)
                    if iszero(rem) { break }
                }
            }
            r := or(
                or(
                    or(mod(and(acc0, M85), P), shl(48, mod(and(shr(85, acc0), M85), P))),
                    shl(96, mod(shr(170, acc0), P))
                ),
                or(shl(144, mod(and(acc1, M128), P)), shl(192, mod(shr(128, acc1), P)))
            )
        }
    }

    /// @notice Evaluates `sum_{i < n} a_i * x^i` for wide EF5 coefficients `a_i` (2 words each from `widePtr`)
    ///         at a canonical base-field point `x`, with one lazy reduction.
    /// @dev Requires canonical `a_i`, `x < P` and `n <= 2^23`: each product is `<= (P - 1)^2 < 2^62` and
    ///      `2^23 * (P - 1)^2 < 2^85`, so no accumulator lane carries.
    function evalWideAtBase(uint256 widePtr, uint256 n, uint256 x) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let acc0 := 0
            let acc1 := 0
            let xp := 1
            let wp := widePtr
            let end := add(widePtr, shl(6, n))
            let x2 := mulmod(x, x, P)
            let x3 := mulmod(x2, x, P)
            let x4 := mulmod(x2, x2, P)
            // Four terms per iteration: `xp = x^i`, then `x^(i+1..i+3)` from the precomputed powers.
            for { let end4 := add(widePtr, shl(6, and(n, not(3)))) } lt(wp, end4) { wp := add(wp, 0x100) } {
                acc0 := add(acc0, mul(mload(wp), xp))
                acc1 := add(acc1, mul(mload(add(wp, 0x20)), xp))
                let t := mulmod(xp, x, P)
                acc0 := add(acc0, mul(mload(add(wp, 0x40)), t))
                acc1 := add(acc1, mul(mload(add(wp, 0x60)), t))
                t := mulmod(xp, x2, P)
                acc0 := add(acc0, mul(mload(add(wp, 0x80)), t))
                acc1 := add(acc1, mul(mload(add(wp, 0xa0)), t))
                t := mulmod(xp, x3, P)
                acc0 := add(acc0, mul(mload(add(wp, 0xc0)), t))
                acc1 := add(acc1, mul(mload(add(wp, 0xe0)), t))
                xp := mulmod(xp, x4, P)
            }
            for {} lt(wp, end) { wp := add(wp, 0x40) } {
                acc0 := add(acc0, mul(mload(wp), xp))
                acc1 := add(acc1, mul(mload(add(wp, 0x20)), xp))
                xp := mulmod(xp, x, P)
            }
            r := or(
                or(
                    or(mod(and(acc0, M85), P), shl(48, mod(and(shr(85, acc0), M85), P))),
                    shl(96, mod(shr(170, acc0), P))
                ),
                or(shl(144, mod(and(acc1, M128), P)), shl(192, mod(shr(128, acc1), P)))
            )
        }
    }

    /// @notice Writes the wide layout of `n` raw little-endian Montgomery EF5 values at `calldata[cdOff + 20i]`
    ///         to `widePtr` (2 words each), without conversion or range check (callers range-check first).
    function storeWideCalldataLE(uint256 widePtr, uint256 cdOff, uint256 n) internal pure {
        assembly ("memory-safe") {
            let end := add(widePtr, shl(6, n))
            for { let wp := widePtr } lt(wp, end) { wp := add(wp, 0x40) } {
                let w := calldataload(cdOff)
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                mstore(wp, or(or(shr(224, w), shl(85, and(shr(192, w), M32))), shl(170, and(shr(160, w), M32))))
                mstore(add(wp, 0x20), or(and(shr(128, w), M32), shl(128, and(shr(96, w), M32))))
                cdOff := add(cdOff, 20)
            }
        }
    }

    /// @notice Reduces a wide accumulator pair (lanes `< 2^85` / `< 2^128`) to a canonical EF5.
    function fromWide(uint256 w0, uint256 w1) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            r := or(
                or(or(mod(and(w0, M85), P), shl(48, mod(and(shr(85, w0), M85), P))), shl(96, mod(shr(170, w0), P))),
                or(shl(144, mod(and(w1, M128), P)), shl(192, mod(shr(128, w1), P)))
            )
        }
    }

    /// @notice Multiplication by `X`: `(c0, c1, c2, c3, c4) -> (c4, c0, c1 - c4, c2, c3)`, as `X^5 = 1 - X^2`.
    /// @dev Requires canonical `a`. Every lane of the sum below is `< 2P`, so one SWAR conditional subtraction
    ///      makes the result canonical.
    function mulX(EF5 a) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let c4 := shr(192, a)
            let s := add(add(shl(48, and(a, M192)), c4), shl(96, sub(P, c4)))
            r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
        }
    }

    /// @notice Stores the multiplication-by-`a` matrix for `mulMat`: the wide layouts of the columns
    ///         `a * X^j`, `j = 0..4` (10 words at `memPtr`).
    /// @dev Requires canonical `a`; every stored lane is canonical.
    function storeMat(uint256 memPtr, EF5 a) internal pure {
        assembly ("memory-safe") {
            for { let end := add(memPtr, 0x140) } 1 {} {
                // storeWide(memPtr, a)
                mstore(memPtr, or(or(and(a, M48), shl(85, and(shr(48, a), M48))), shl(170, and(shr(96, a), M48))))
                mstore(add(memPtr, 0x20), or(and(shr(144, a), M48), shl(128, shr(192, a))))
                memPtr := add(memPtr, 0x40)
                if eq(memPtr, end) { break }
                // a = mulX(a)
                let c4 := shr(192, a)
                let s := add(add(shl(48, and(a, M192)), c4), shl(96, sub(P, c4)))
                a := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
            }
        }
    }

    /// @notice `a * b` for the matrix `storeMat(matPtr, a)` and `b` with 5 lanes `< 2^48` (e.g. canonical):
    ///         `sum_j b_j * (a * X^j)` with 10 lane-parallel products and one lazy reduction.
    /// @dev Each product lane is `< 2^48 * P < 2^79` and five of them sum to `< 2^82`, so no 85- or
    ///      128-bit accumulator lane carries.
    function mulMat(uint256 matPtr, EF5 b) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let b0 := and(b, M48)
            let b1 := and(shr(48, b), M48)
            let b2 := and(shr(96, b), M48)
            let b3 := and(shr(144, b), M48)
            let b4 := shr(192, b)
            let w0 :=
                add(
                    add(
                        add(mul(b0, mload(matPtr)), mul(b1, mload(add(matPtr, 0x40)))),
                        mul(b2, mload(add(matPtr, 0x80)))
                    ),
                    add(mul(b3, mload(add(matPtr, 0xc0))), mul(b4, mload(add(matPtr, 0x100))))
                )
            let w1 :=
                add(
                    add(
                        add(mul(b0, mload(add(matPtr, 0x20))), mul(b1, mload(add(matPtr, 0x60)))),
                        mul(b2, mload(add(matPtr, 0xa0)))
                    ),
                    add(mul(b3, mload(add(matPtr, 0xe0))), mul(b4, mload(add(matPtr, 0x120))))
                )
            r := or(
                or(or(mod(and(w0, M85), P), shl(48, mod(and(shr(85, w0), M85), P))), shl(96, mod(shr(170, w0), P))),
                or(shl(144, mod(and(w1, M128), P)), shl(192, mod(shr(128, w1), P)))
            )
        }
    }

    /// @notice Stores the wide layouts of `a^0 .. a^(n-1)` at `widePtr` (2 words each) for the matrix
    ///         `storeMat(matPtr, a)` and returns `a^n`. Every stored lane is canonical.
    function storePowersWide(uint256 matPtr, uint256 widePtr, uint256 n) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            r := 1
            for { let end := add(widePtr, shl(6, n)) } lt(widePtr, end) { widePtr := add(widePtr, 0x40) } {
                let b0 := and(r, M48)
                let b1 := and(shr(48, r), M48)
                let b2 := and(shr(96, r), M48)
                let b3 := and(shr(144, r), M48)
                let b4 := shr(192, r)
                mstore(widePtr, or(or(b0, shl(85, b1)), shl(170, b2)))
                mstore(add(widePtr, 0x20), or(b3, shl(128, b4)))
                // r = a * r (as `mulMat`)
                let w0 :=
                    add(
                        add(
                            add(mul(b0, mload(matPtr)), mul(b1, mload(add(matPtr, 0x40)))),
                            mul(b2, mload(add(matPtr, 0x80)))
                        ),
                        add(mul(b3, mload(add(matPtr, 0xc0))), mul(b4, mload(add(matPtr, 0x100))))
                    )
                let w1 :=
                    add(
                        add(
                            add(mul(b0, mload(add(matPtr, 0x20))), mul(b1, mload(add(matPtr, 0x60)))),
                            mul(b2, mload(add(matPtr, 0xa0)))
                        ),
                        add(mul(b3, mload(add(matPtr, 0xe0))), mul(b4, mload(add(matPtr, 0x120))))
                    )
                r := or(
                    or(or(mod(and(w0, M85), P), shl(48, mod(and(shr(85, w0), M85), P))), shl(96, mod(shr(170, w0), P))),
                    or(shl(144, mod(and(w1, M128), P)), shl(192, mod(shr(128, w1), P)))
                )
            }
        }
    }

    /// @notice Horner step over `n` raw little-endian Montgomery EF5 values `v_i` at `calldata[cdOff + 20i]`:
    ///         returns `acc * a^n + sum_{i < n} v_i * a^i` for the matrix `storeMat(matPtr, a)`.
    /// @dev Requires canonical `acc` and range-checked `v_i`; each step is `mulMat` followed by an addition.
    function hornerMatCalldataLE(uint256 matPtr, uint256 cdOff, uint256 n, EF5 acc) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            r := acc
            for { let p := add(cdOff, mul(n, 20)) } gt(p, cdOff) {} {
                p := sub(p, 20)
                // r = a * r
                let b0 := and(r, M48)
                let b1 := and(shr(48, r), M48)
                let b2 := and(shr(96, r), M48)
                let b3 := and(shr(144, r), M48)
                let b4 := shr(192, r)
                let w0 :=
                    add(
                        add(
                            add(mul(b0, mload(matPtr)), mul(b1, mload(add(matPtr, 0x40)))),
                            mul(b2, mload(add(matPtr, 0x80)))
                        ),
                        add(mul(b3, mload(add(matPtr, 0xc0))), mul(b4, mload(add(matPtr, 0x100))))
                    )
                let w1 :=
                    add(
                        add(
                            add(mul(b0, mload(add(matPtr, 0x20))), mul(b1, mload(add(matPtr, 0x60)))),
                            mul(b2, mload(add(matPtr, 0xa0)))
                        ),
                        add(mul(b3, mload(add(matPtr, 0xe0))), mul(b4, mload(add(matPtr, 0x120))))
                    )
                r := or(
                    or(or(mod(and(w0, M85), P), shl(48, mod(and(shr(85, w0), M85), P))), shl(96, mod(shr(170, w0), P))),
                    or(shl(144, mod(and(w1, M128), P)), shl(192, mod(shr(128, w1), P)))
                )
                // r = r + v (SWAR, as `add`)
                let w := calldataload(p)
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                let s :=
                    add(
                        r,
                        or(
                            or(or(shr(224, w), shl(48, and(shr(192, w), M32))), shl(96, and(shr(160, w), M32))),
                            or(shl(144, and(shr(128, w), M32)), shl(192, and(shr(96, w), M32)))
                        )
                    )
                r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
            }
        }
    }

    /// @notice For `z` in F_p^5, returns `Q(x) = prod_{i=1..4} (x - z^(p^i)) = x^4 + q3 x^3 + q2 x^2 + q1 x + q0`
    ///         and the coefficients `d_0..d_4` of `D(x) = (x - z) * Q(x) = x^5 + sum_k d_k x^k`, packed in the
    ///         lanes of `d` (lane `k` = `d_k`).
    /// @dev `D(x) = prod_{i=0..4} (x - z^(p^i))` is fixed by the Frobenius, so `D` has base-field coefficients
    ///      and `D(x) = -N(z - x)` for base-field `x`. Hence `1 / (z - x) = -Q(x) / D(x)`, and `D(x) = 0` iff
    ///      `x == z`.
    function linearInverseCoeffs(EF5 z) internal pure returns (EF5 q0, EF5 q1, EF5 q2, EF5 q3, uint256 d) {
        EF5 z1 = frobenius(z);
        EF5 z2 = frobenius(z1);
        EF5 z3 = frobenius(z2);
        EF5 z4 = frobenius(z3);
        // (x - z1)(x - z2) = x^2 + q1 x + q0
        q1 = neg(add(z1, z2));
        q0 = mul(z1, z2);
        // * (x - z3)
        q2 = sub(q1, z3);
        q1 = sub(q0, mul(z3, q1));
        q0 = neg(mul(z3, q0));
        // * (x - z4)
        q3 = sub(q2, z4);
        q2 = sub(q1, mul(z4, q2));
        q1 = sub(q0, mul(z4, q1));
        q0 = neg(mul(z4, q0));
        // D = (x - z) * Q: d_0 = -z q0, d_k = q_(k-1) - z q_k, d_4 = q3 - z.
        uint256 d0 = EF5.unwrap(neg(mul(z, q0)));
        uint256 d1 = EF5.unwrap(sub(q0, mul(z, q1)));
        uint256 d2 = EF5.unwrap(sub(q1, mul(z, q2)));
        uint256 d3 = EF5.unwrap(sub(q2, mul(z, q3)));
        uint256 d4 = EF5.unwrap(sub(q3, z));
        d = d0 | (d1 << 48) | (d2 << 96) | (d3 << 144) | (d4 << 192);
    }

    /// @notice Reverses the low `bits` bits of `x` (`x < 2^bits`, `bits <= 32`).
    function reverseBits(uint256 x, uint256 bits) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(and(shr(1, x), 0x55555555), shl(1, and(x, 0x55555555)))
            r := or(and(shr(2, r), 0x33333333), shl(2, and(r, 0x33333333)))
            r := or(and(shr(4, r), 0x0f0f0f0f), shl(4, and(r, 0x0f0f0f0f)))
            r := or(and(shr(8, r), 0x00ff00ff), shl(8, and(r, 0x00ff00ff)))
            r := shr(sub(32, bits), or(shr(16, r), shl(16, and(r, 0xffff))))
        }
    }

    /// @notice Reads one 4-byte little-endian Montgomery KoalaBear element from `calldata[offset]`,
    ///         checks `m < P`, and returns its canonical value.
    function loadBaseMontLE(uint256 offset) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            let w := shr(224, calldataload(offset))
            // bswap32(w)
            w := or(shl(8, and(w, 0x00ff00ff)), and(shr(8, w), 0x00ff00ff))
            w := or(shl(16, and(w, 0x0000ffff)), shr(16, w))
            if iszero(lt(w, P)) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            v := mulmod(w, R_INV, P)
        }
    }

    /// @notice Reads 20 bytes of little-endian Plonky3 Montgomery values from `calldata[offset]`,
    ///         checks `m < P` on every coordinate, and converts to canonical EF5.
    function loadCalldataMontLE(uint256 offset) internal pure returns (EF5 e) {
        assembly ("memory-safe") {
            let w := calldataload(offset)
            w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
            w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
            let x0 := shr(224, w)
            let x1 := and(shr(192, w), M32)
            let x2 := and(shr(160, w), M32)
            let x3 := and(shr(128, w), M32)
            let x4 := and(shr(96, w), M32)
            if iszero(and(and(and(lt(x0, P), lt(x1, P)), and(lt(x2, P), lt(x3, P))), lt(x4, P))) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            e := or(
                or(
                    or(mulmod(x0, R_INV, P), shl(48, mulmod(x1, R_INV, P))),
                    or(shl(96, mulmod(x2, R_INV, P)), shl(144, mulmod(x3, R_INV, P)))
                ),
                shl(192, mulmod(x4, R_INV, P))
            )
        }
    }

    /// @notice Encodes canonical `a` into 20 bytes of Plonky3 little-endian Montgomery form at `memPtr`.
    /// @dev Writes 32 bytes (20 valid bytes + 12 trailing zero bytes); callers overwrite or stop at `+20`.
    function storeMontLE(uint256 memPtr, EF5 a) internal pure {
        assembly ("memory-safe") {
            let m0 := mulmod(and(a, M48), R, P)
            let m1 := mulmod(and(shr(48, a), M48), R, P)
            let m2 := mulmod(and(shr(96, a), M48), R, P)
            let m3 := mulmod(and(shr(144, a), M48), R, P)
            let m4 := mulmod(shr(192, a), R, P)
            let w := or(or(or(shl(224, m0), shl(192, m1)), or(shl(160, m2), shl(128, m3))), shl(96, m4))
            w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
            w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
            mstore(memPtr, w)
        }
    }

    /// @notice Verifies every 4-byte big-endian KoalaBear element in `calldata[offset : offset + len]` is `< P`.
    /// @dev Reverts with `NonCanonicalFieldElement()` if `len` is not a multiple of 4 or any lane is `>= P`.
    function checkCalldataFields(uint256 offset, uint256 len) internal pure {
        assembly ("memory-safe") {
            if and(len, 3) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            let bad := 0
            for { let i := 0 } lt(i, len) { i := add(i, 32) } {
                let w := calldataload(add(offset, i))
                let left := sub(len, i)
                if lt(left, 32) {
                    w := and(w, not(shr(shl(3, left), not(0))))
                }
                bad := or(bad, or(add(and(w, EM32), CE32), add(and(shr(32, w), EM32), CE32)))
            }
            if and(bad, CM32) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
        }
    }

    /// @notice Reads 20 bytes (5 big-endian canonical u32s) from `calldata[offset]` into an EF5.
    function loadCalldata(uint256 offset) internal pure returns (EF5 e) {
        assembly ("memory-safe") {
            let w := calldataload(offset)
            let x0 := shr(224, w)
            let x1 := and(shr(192, w), M32)
            let x2 := and(shr(160, w), M32)
            let x3 := and(shr(128, w), M32)
            let x4 := and(shr(96, w), M32)
            if iszero(and(and(and(lt(x0, P), lt(x1, P)), and(lt(x2, P), lt(x3, P))), lt(x4, P))) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            e := or(or(or(x0, shl(48, x1)), or(shl(96, x2), shl(144, x3))), shl(192, x4))
        }
    }

    /// @notice Reads 20 bytes of big-endian Plonky3 Montgomery values from `calldata[offset]`,
    ///         checks `m < P` on every coordinate, and converts to canonical form.
    function loadCalldataMont(uint256 offset) internal pure returns (EF5 e) {
        assembly ("memory-safe") {
            let w := calldataload(offset)
            let x0 := shr(224, w)
            let x1 := and(shr(192, w), M32)
            let x2 := and(shr(160, w), M32)
            let x3 := and(shr(128, w), M32)
            let x4 := and(shr(96, w), M32)
            if iszero(and(and(and(lt(x0, P), lt(x1, P)), and(lt(x2, P), lt(x3, P))), lt(x4, P))) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            e := or(
                or(
                    or(mulmod(x0, R_INV, P), shl(48, mulmod(x1, R_INV, P))),
                    or(shl(96, mulmod(x2, R_INV, P)), shl(144, mulmod(x3, R_INV, P)))
                ),
                shl(192, mulmod(x4, R_INV, P))
            )
        }
    }

    /// @notice Extension addition: `a + b` (branchless SWAR across all 5 lanes).
    function add(EF5 a, EF5 b) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let s := add(a, b)
            r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
        }
    }

    /// @notice Extension subtraction: `a - b` (branchless SWAR across all 5 lanes).
    function sub(EF5 a, EF5 b) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let s := add(a, sub(PL48, b))
            r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
        }
    }

    /// @notice Extension negation: `-a`.
    function neg(EF5 a) internal pure returns (EF5 r) {
        return sub(ZERO, a);
    }

    /// @notice Extension multiplication in F_p[X] / (X^5 + X^2 - 1), lazy-reduced (one MOD per lane).
    /// @dev Splits `a` and `b` by parity into 96-bit-spaced blocks `ae = a0 + a2*2^96`,
    ///      `ao = a1 + a3*2^96`, `a4` (and `be, bo, b4`), reducing 25 scalar products to 9 EVM `MUL`s.
    ///      Every product lane is `<= 4*(P-1)^2 < 2^64` (top lane `<= 2*(P-1)^2 < 2^63 < 2^64`, so
    ///      bits `[192, 255]` never overflow `uint256`), `c4 <= 5*(P-1)^2 < 2^65 < 2^96`, and
    ///      `BIAS = P << 40 > 4*(P-1)^2 >= max(c5, c6, c7, c8)` prevents underflow on subtractions.
    function mul(EF5 a, EF5 b) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let ae := and(a, MASK_02)
            let ao := and(shr(48, a), MASK_02)
            let a4 := shr(192, a)
            let be := and(b, MASK_02)
            let bo := and(shr(48, b), MASK_02)
            let b4 := shr(192, b)

            // 9 block products (stride 96 represents X^2):
            //   ee = (c0,   ee2,  ee4)   oo = (oo2, oo4, oo6)   eo = (c1, c3, eo5)
            //   e4 = (e4_4, e4_6, 0)     o4 = (o4_5, c7, 0)     c8 = a4*b4
            let ee := mul(ae, be)
            let oo := mul(ao, bo)
            let eo := add(mul(ae, bo), mul(ao, be))
            let e4 := add(mul(ae, b4), mul(a4, be))
            let o4 := add(mul(ao, b4), mul(a4, bo))
            let c8 := mul(a4, b4)

            let c5 := add(shr(192, eo), and(o4, M96))
            let c6 := add(shr(192, oo), shr(96, e4))
            let c7 := shr(96, o4)
            // Lanes 0 and 1 hold c2 = ee2 + oo2 and c4 = ee4 + oo4 + e4_4; lane 2 stays oo6 < 2^62.
            let c24 := add(add(shr(96, ee), oo), shl(96, and(e4, M96)))

            // X^5 = 1 - X^2 =>
            //   r0 = c0 + c5 - c8
            //   r1 = c1 + c6
            //   r2 = c2 - c5 + c7 + c8
            //   r3 = c3 - c6 + c8
            //   r4 = c4 - c7
            r := mod(add(add(and(ee, M96), c5), sub(BIAS, c8)), P)
            r := or(r, shl(48, mod(add(and(eo, M96), c6), P)))
            r := or(r, shl(96, mod(add(add(and(c24, M96), add(c7, c8)), sub(BIAS, c5)), P)))
            r := or(r, shl(144, mod(add(and(shr(96, eo), M96), add(c8, sub(BIAS, c6))), P)))
            r := or(r, shl(192, mod(add(and(shr(96, c24), M96), sub(BIAS, c7)), P)))
        }
    }

    /// @notice Multiplies an EF5 element by a canonical base-field scalar `s < P`.
    function mulBase(EF5 a, uint256 s) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            r := mulmod(and(a, M48), s, P)
            r := or(r, shl(48, mulmod(and(shr(48, a), M48), s, P)))
            r := or(r, shl(96, mulmod(and(shr(96, a), M48), s, P)))
            r := or(r, shl(144, mulmod(and(shr(144, a), M48), s, P)))
            r := or(r, shl(192, mulmod(shr(192, a), s, P)))
        }
    }

    /// @notice Frobenius endomorphism `a^P` via the precomputed 5x5 matrix over F_p.
    function frobenius(EF5 a) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let a0 := and(a, M48)
            let a1 := and(shr(48, a), M48)
            let a2 := and(shr(96, a), M48)
            let a3 := and(shr(144, a), M48)
            let a4 := shr(192, a)

            let r0 :=
                mod(
                    add(
                        a0,
                        add(
                            add(mul(0x5df5feeb, a1), mul(0x64280990, a2)),
                            add(mul(0x1a4ca5a4, a3), mul(0x5153c3c1, a4))
                        )
                    ),
                    P
                )
            let r1 :=
                mod(
                    add(add(mul(0x45ecc3a0, a1), mul(0x00151662, a2)), add(mul(0x1342862e, a3), mul(0x443b54a6, a4))),
                    P
                )
            let r2 :=
                mod(
                    add(add(mul(0x5d70a179, a1), mul(0x24abc758, a2)), add(mul(0x2a053dae, a3), mul(0x77b5ff2f, a4))),
                    P
                )
            let r3 :=
                mod(
                    add(add(mul(0x47ef5387, a1), mul(0x5242ba9a, a2)), add(mul(0x562a6968, a3), mul(0x088b9b96, a4))),
                    P
                )
            let r4 :=
                mod(
                    add(add(mul(0x00250cf2, a1), mul(0x119bee90, a2)), add(mul(0x1e02e144, a3), mul(0x3d3d0ba1, a4))),
                    P
                )
            r := or(or(or(r0, shl(48, r1)), or(shl(96, r2), shl(144, r3))), shl(192, r4))
        }
    }

    /// @notice Base-field inverse `a^(P - 2) mod P` using a 35-MULMOD addition chain.
    /// @dev `P - 2 = ((2^6 - 1) << 25) + (2^24 - 1)`. Reverts on `a == 0`.
    function invBase(uint256 a) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            if iszero(a) {
                mstore(0x00, 0x23d359a3) // DivisionByZero()
                revert(0x1c, 0x04)
            }
            let x2 := mulmod(mulmod(a, a, P), a, P) // a^(2^2 - 1)
            let x3 := mulmod(mulmod(x2, x2, P), a, P) // a^(2^3 - 1)
            let t := mulmod(x3, x3, P)
            t := mulmod(t, t, P)
            t := mulmod(t, t, P)
            let x6 := mulmod(t, x3, P) // a^(2^6 - 1)

            t := x6
            for { let i := 0 } lt(i, 6) { i := add(i, 1) } { t := mulmod(t, t, P) }
            let x12 := mulmod(t, x6, P) // a^(2^12 - 1)

            t := x12
            for { let i := 0 } lt(i, 12) { i := add(i, 1) } { t := mulmod(t, t, P) }
            let x24 := mulmod(t, x12, P) // a^(2^24 - 1)

            // r = x6^(2^25) * x24
            r := x6
            for { let i := 0 } lt(i, 25) { i := add(i, 1) } { r := mulmod(r, r, P) }
            r := mulmod(r, x24, P)
        }
    }

    /// @notice Extension inverse `a^(-1)` via the Frobenius norm: `a^(p + p^2 + p^3 + p^4) / N(a)`.
    /// @dev Reverts with `DivisionByZero()` if `a == 0`.
    function inv(EF5 a) internal pure returns (EF5) {
        if (EF5.unwrap(a) == 0) revert DivisionByZero();
        EF5 f = frobenius(a);
        f = frobenius(mul(f, a));
        f = frobenius(mul(f, a));
        f = frobenius(mul(f, a)); // a^(p + p^2 + p^3 + p^4)
        // Only coordinate 0 of `a * f` is nonzero (= N(a) in F_p).
        uint256 norm;
        assembly ("memory-safe") {
            let a0 := and(a, M48)
            let a1 := and(shr(48, a), M48)
            let a2 := and(shr(96, a), M48)
            let a3 := and(shr(144, a), M48)
            let a4 := shr(192, a)
            let b0 := and(f, M48)
            let b1 := and(shr(48, f), M48)
            let b2 := and(shr(96, f), M48)
            let b3 := and(shr(144, f), M48)
            let b4 := shr(192, f)
            let c8 := mul(a4, b4)
            let c5 := add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1)))
            norm := mod(add(add(mul(a0, b0), c5), sub(BIAS, c8)), P)
        }
        return mulBase(f, invBase(norm));
    }

    /// @notice Base-field exponentiation `base^e mod P`.
    function powBase(uint256 base, uint256 e) internal pure returns (uint256 acc) {
        assembly ("memory-safe") {
            acc := 1
            for {} e { e := shr(1, e) } {
                if and(e, 1) { acc := mulmod(acc, base, P) }
                base := mulmod(base, base, P)
            }
        }
    }

    /// @notice Subtracts a canonical base-field scalar `s < P` from coordinate 0 of `a`.
    function subBase(EF5 a, uint256 s) internal pure returns (EF5 r) {
        assembly ("memory-safe") {
            let c0 := addmod(and(a, M48), sub(P, s), P)
            r := or(and(a, not(M48)), c0)
        }
    }

    /// @notice Batch-inverts canonical base-field `values` in place via Montgomery's trick (1 `invBase` +
    ///         3(n-1) `MULMOD`s).
    /// @dev Reverts with `DivisionByZero()` if any entry is zero.
    function batchInvBase(uint256[] memory values) internal pure {
        uint256 n = values.length;
        if (n == 0) return;
        uint256[] memory prefix = new uint256[](n);
        uint256 acc = 1;
        assembly ("memory-safe") {
            for { let o := 0x20 } lt(o, add(shl(5, n), 0x20)) { o := add(o, 0x20) } {
                mstore(add(prefix, o), acc)
                acc := mulmod(acc, mload(add(values, o)), P)
            }
        }
        uint256 invAcc = invBase(acc);
        assembly ("memory-safe") {
            for { let o := shl(5, n) } o { o := sub(o, 0x20) } {
                let v := mload(add(values, o))
                mstore(add(values, o), mulmod(invAcc, mload(add(prefix, o)), P))
                invAcc := mulmod(invAcc, v, P)
            }
        }
    }

    /// @notice Batch-inverts `values` in place via Montgomery's trick (1 `inv` + 3(n-1) `mul`).
    /// @dev Reverts with `DivisionByZero()` if any entry is zero.
    function batchInv(EF5[] memory values) internal pure {
        uint256 n = values.length;
        if (n == 0) return;
        EF5[] memory prefix = new EF5[](n);
        EF5 acc = ONE;
        for (uint256 i = 0; i < n; ++i) {
            EF5 v = values[i];
            if (EF5.unwrap(v) == 0) revert DivisionByZero();
            prefix[i] = acc;
            acc = mul(acc, v);
        }
        EF5 invAcc = inv(acc);
        for (uint256 i = n; i > 0;) {
            unchecked {
                --i;
            }
            EF5 v = values[i];
            values[i] = mul(invAcc, prefix[i]);
            invAcc = mul(invAcc, v);
        }
    }
}
// forge-lint: disable-end(require-revert-in-loop)
