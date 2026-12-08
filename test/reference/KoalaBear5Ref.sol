// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Test-only copy of the pre-optimization verifier (identifiers suffixed `Ref`), kept as the
// differential reference for `test/HidingFriVerifierDiff.t.sol`.

// forge-lint: disable-start(require-revert-in-loop)
// Bounded canonical-check and batch-inversion loops intentionally revert on invalid elements.
/// @notice Packed quintic extension element in KoalaBear^5 = F_p[X] / (X^5 + X^2 - 1).
/// @dev Coefficient `i` (0..4) occupies bits `[48*i, 48*i + 31]` in canonical form `< P`.
///      Top 17 bits of each 48-bit lane are always zero, giving headroom for branchless SWAR add/sub.
type EF5Ref is uint256;

/// @title KoalaBear5Ref
/// @notice Minimal, gas-optimized KoalaBear (p = 2^31 - 2^24 + 1) and quintic extension arithmetic
///         plus branchless SWAR canonical range checks for Plonky3 Hiding FRI verification on Monad.
/// @dev Matches Plonky3's `QuinticTrinomialExtensionField<KoalaBear>` (irreducible X^5 + X^2 - 1).
library KoalaBear5Ref {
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

    /// @notice Multiplicative identity in EF5Ref: 1 + 0*X + ... + 0*X^4.
    EF5Ref internal constant ONE = EF5Ref.wrap(1);
    /// @notice Additive identity in EF5Ref.
    EF5Ref internal constant ZERO = EF5Ref.wrap(0);

    // 48-bit lane masks for 5-coefficient SWAR arithmetic.
    uint256 private constant M48 = 0xffffffffffff;
    uint256 private constant M32 = 0xffffffff;
    uint256 private constant ADJ48 = 0x000080ffffff_000080ffffff_000080ffffff_000080ffffff_000080ffffff; // (2^32 - P) in each 48b lane
    uint256 private constant LSB48 = 0x000000000001_000000000001_000000000001_000000000001_000000000001;
    uint256 private constant PL48 = 0x00007f000001_00007f000001_00007f000001_00007f000001_00007f000001;
    uint256 private constant BIAS = 0x7f0000010000000000; // P << 40: multiple of P strictly exceeding 4*(P-1)^2

    // 32-bit SWAR canonical range-check masks (8 big-endian u32s per EVM word).
    uint256 private constant EM32 = 0x00000000ffffffff_00000000ffffffff_00000000ffffffff_00000000ffffffff;
    uint256 private constant CE32 = 0x0000000080ffffff_0000000080ffffff_0000000080ffffff_0000000080ffffff;
    uint256 private constant CM32 = 0x0000000100000000_0000000100000000_0000000100000000_0000000100000000;

    // SWAR byte-swap masks for reversing byte order within each of 8 packed 32-bit lanes.
    uint256 private constant BS8 = 0x00ff00ff00ff00ff_00ff00ff00ff00ff_00ff00ff00ff00ff_00ff00ff00ff00ff;
    uint256 private constant BS16 = 0x0000ffff0000ffff_0000ffff0000ffff_0000ffff0000ffff_0000ffff0000ffff;

    /// @notice Packs five canonical base-field coefficients (< P) into an EF5Ref element.
    function pack(uint256 c0, uint256 c1, uint256 c2, uint256 c3, uint256 c4) internal pure returns (EF5Ref r) {
        assembly ("memory-safe") {
            if iszero(and(and(and(lt(c0, P), lt(c1, P)), and(lt(c2, P), lt(c3, P))), lt(c4, P))) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
            r := or(or(or(c0, shl(48, c1)), or(shl(96, c2), shl(144, c3))), shl(192, c4))
        }
    }

    /// @notice Unpacks an EF5Ref element into its five canonical base-field coefficients.
    function unpack(EF5Ref a) internal pure returns (uint256 c0, uint256 c1, uint256 c2, uint256 c3, uint256 c4) {
        assembly ("memory-safe") {
            c0 := and(a, M48)
            c1 := and(shr(48, a), M48)
            c2 := and(shr(96, a), M48)
            c3 := and(shr(144, a), M48)
            c4 := shr(192, a)
        }
    }

    /// @notice Returns true iff every lane of `a` is canonical (`< P`) and no stray bits are set.
    function isCanonical(EF5Ref a) internal pure returns (bool ok) {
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
    function checkCalldataFieldsLE(uint256 offset, uint256 len) internal pure {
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
                // Swap each 32-bit lane from little-endian to big-endian, then SWAR range-check.
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                bad := or(bad, or(add(and(w, EM32), CE32), add(and(shr(32, w), EM32), CE32)))
            }
            if and(bad, CM32) {
                mstore(0x00, 0xdacac2dd) // NonCanonicalFieldElement()
                revert(0x1c, 0x04)
            }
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
    ///         checks `m < P` on every coordinate, and converts to canonical EF5Ref.
    function loadCalldataMontLE(uint256 offset) internal pure returns (EF5Ref e) {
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
    function storeMontLE(uint256 memPtr, EF5Ref a) internal pure {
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

    /// @notice Reads 20 bytes (5 big-endian canonical u32s) from `calldata[offset]` into an EF5Ref.
    function loadCalldata(uint256 offset) internal pure returns (EF5Ref e) {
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
    function loadCalldataMont(uint256 offset) internal pure returns (EF5Ref e) {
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
    function add(EF5Ref a, EF5Ref b) internal pure returns (EF5Ref r) {
        assembly ("memory-safe") {
            let s := add(a, b)
            r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
        }
    }

    /// @notice Extension subtraction: `a - b` (branchless SWAR across all 5 lanes).
    function sub(EF5Ref a, EF5Ref b) internal pure returns (EF5Ref r) {
        assembly ("memory-safe") {
            let s := add(a, sub(PL48, b))
            r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
        }
    }

    /// @notice Extension negation: `-a`.
    function neg(EF5Ref a) internal pure returns (EF5Ref r) {
        return sub(ZERO, a);
    }

    /// @notice Extension multiplication in F_p[X] / (X^5 + X^2 - 1), lazy-reduced (one MOD per lane).
    function mul(EF5Ref a, EF5Ref b) internal pure returns (EF5Ref r) {
        assembly ("memory-safe") {
            let a0 := and(a, M48)
            let a1 := and(shr(48, a), M48)
            let a2 := and(shr(96, a), M48)
            let a3 := and(shr(144, a), M48)
            let a4 := shr(192, a)
            let b0 := and(b, M48)
            let b1 := and(shr(48, b), M48)
            let b2 := and(shr(96, b), M48)
            let b3 := and(shr(144, b), M48)
            let b4 := shr(192, b)

            // X^5 = 1 - X^2 =>
            //   r0 = c0 + c5 - c8
            //   r1 = c1 + c6
            //   r2 = c2 - c5 + c7 + c8
            //   r3 = c3 - c6 + c8
            //   r4 = c4 - c7
            let c8 := mul(a4, b4)
            let c5 := add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1)))
            r := mod(add(add(mul(a0, b0), c5), sub(BIAS, c8)), P)

            let c7 := add(mul(a3, b4), mul(a4, b3))
            r := or(
                r,
                shl(96, mod(add(add(add(mul(a0, b2), mul(a1, b1)), add(mul(a2, b0), c7)), add(c8, sub(BIAS, c5))), P))
            )

            let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2))
            r := or(r, shl(48, mod(add(add(mul(a0, b1), mul(a1, b0)), c6), P)))

            r := or(
                r,
                shl(
                    144,
                    mod(
                        add(add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0))), add(c8, sub(BIAS, c6))),
                        P
                    )
                )
            )

            r := or(
                r,
                shl(
                    192,
                    mod(
                        add(
                            add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, b2), mul(a3, b1))),
                            add(mul(a4, b0), sub(BIAS, c7))
                        ),
                        P
                    )
                )
            )
        }
    }

    /// @notice Multiplies an EF5Ref element by a canonical base-field scalar `s < P`.
    function mulBase(EF5Ref a, uint256 s) internal pure returns (EF5Ref r) {
        assembly ("memory-safe") {
            r := mulmod(and(a, M48), s, P)
            r := or(r, shl(48, mulmod(and(shr(48, a), M48), s, P)))
            r := or(r, shl(96, mulmod(and(shr(96, a), M48), s, P)))
            r := or(r, shl(144, mulmod(and(shr(144, a), M48), s, P)))
            r := or(r, shl(192, mulmod(shr(192, a), s, P)))
        }
    }

    /// @notice Frobenius endomorphism `a^P` via the precomputed 5x5 matrix over F_p.
    function frobenius(EF5Ref a) internal pure returns (EF5Ref r) {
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
    function inv(EF5Ref a) internal pure returns (EF5Ref) {
        if (EF5Ref.unwrap(a) == 0) revert DivisionByZero();
        EF5Ref f = frobenius(a);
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
    function subBase(EF5Ref a, uint256 s) internal pure returns (EF5Ref r) {
        assembly ("memory-safe") {
            let c0 := addmod(and(a, M48), sub(P, s), P)
            r := or(and(a, not(M48)), c0)
        }
    }

    /// @notice Batch-inverts `values` in place via Montgomery's trick (1 `inv` + 3(n-1) `mul`).
    /// @dev Reverts with `DivisionByZero()` if any entry is zero.
    function batchInv(EF5Ref[] memory values) internal pure {
        uint256 n = values.length;
        if (n == 0) return;
        EF5Ref[] memory prefix = new EF5Ref[](n);
        EF5Ref acc = ONE;
        for (uint256 i = 0; i < n; ++i) {
            EF5Ref v = values[i];
            if (EF5Ref.unwrap(v) == 0) revert DivisionByZero();
            prefix[i] = acc;
            acc = mul(acc, v);
        }
        EF5Ref invAcc = inv(acc);
        for (uint256 i = n; i > 0;) {
            unchecked {
                --i;
            }
            EF5Ref v = values[i];
            values[i] = mul(invAcc, prefix[i]);
            invAcc = mul(invAcc, v);
        }
    }
}
// forge-lint: disable-end(require-revert-in-loop)
