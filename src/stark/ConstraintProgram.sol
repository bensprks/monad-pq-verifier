// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5, M32, M48, PL48, BS8, BS16} from "../fields/KoalaBear5.sol";
import {UniStarkVerifier} from "./UniStarkVerifier.sol";

/// @title ConstraintProgram
/// @notice Interpreter for an AIR's constraint DAG encoded as straight-line register bytecode, for
///         `_evalConstraints` folds too large to emit as Solidity under the 128 KiB code-size limit.
///         `monad_pq_prover::constraint_program` encodes the program and runs the same semantics in Rust.
/// @dev Every value is one word: a canonical base-field element (`< P`) or a packed `EF5`; a base value is
///      also a valid `EF5` (coefficient 0), so extension `add`/`sub`/`neg` accept either kind and only
///      multiplications are typed. Instructions (big-endian fields, `dst`, `a`, `b` are 16-bit slots):
///
///      | op | bytes | effect |
///      |---|---|---|
///      | `0x00` | 1 | end: return `acc` |
///      | `0x01`/`0x02` | 5 | `dst = main[col]` at zeta / zeta * g (`col` 16-bit) |
///      | `0x03` | 5 | `dst = publicValues[i]` |
///      | `0x04` | 5 | `dst = periodic[i]` |
///      | `0x05`/`0x06` | 5 | `dst = auxLocal[i]` / `auxNext[i]` |
///      | `0x07`/`0x08` | 5 | `dst = challenges[i]` / `challengeValues[i]` |
///      | `0x09`/`0x0a`/`0x0b` | 3 | `dst = isFirstRow` / `isLastRow` / `isTransition` |
///      | `0x0c` | 7 | `dst = c` (32-bit canonical base constant) |
///      | `0x0d` | 23 | `dst = (c0..c4)` (canonical extension constant) |
///      | `0x10`/`0x11`/`0x12` | 7 | `dst = a + b` / `a - b` / `a * b` (extension) |
///      | `0x13` | 5 | `dst = -a` |
///      | `0x14` | 7 | `dst = a * b`, `b` base |
///      | `0x15` | 9 | `dst = a * c`, `c` a 32-bit canonical base constant |
///      | `0x16` | 9 | `dst = a + c`, `c` as above |
///      | `0x18`/`0x19`/`0x1a` | 7 | base `a + b` / `a - b` / `a * b` |
///      | `0x1b` | 5 | base `-a` |
///      | `0x20` | 3 | `acc = acc * alpha + slot[a]` |
///
///      The encoder only emits indices below the declared array lengths and reads every slot after it is
///      written; the interpreter does not re-check either. Constants and calldata openings are canonical
///      (`UniStarkVerifier` range-checks the openings before folding).
library ConstraintProgram {
    uint256 private constant P = 0x7f000001;
    uint256 private constant R_INV = 0x3f010000;
    uint256 private constant ADJ48 = 0x000080ffffff_000080ffffff_000080ffffff_000080ffffff_000080ffffff;
    uint256 private constant LSB48 = 0x000000000001_000000000001_000000000001_000000000001_000000000001;
    uint256 private constant BIAS = 0x7f0000010000000000;

    error InvalidInstruction();

    /// @notice Runs `prog` over `io` with `numSlots` registers and the periodic values `periodic`.
    function run(
        bytes memory prog,
        uint256 numSlots,
        UniStarkVerifier.ConstraintInputs memory io,
        EF5[] memory periodic
    ) internal pure returns (EF5 acc) {
        uint256 ml = io.mainLocal;
        uint256 mn = io.mainNext;
        uint256[] memory pv = io.publicValues;
        EF5 alpha = io.alpha;
        EF5 first = io.isFirstRow;
        EF5 last = io.isLastRow;
        EF5 trans = io.isTransition;
        EF5[] memory al = io.auxLocal;
        EF5[] memory an = io.auxNext;
        EF5[] memory ch = io.challenges;
        EF5[] memory cv = io.challengeValues;
        uint256[] memory slots = new uint256[](numSlots);
        assembly ("memory-safe") {
            function eadd(a, b) -> r {
                let s := add(a, b)
                r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
            }
            function esub(a, b) -> r {
                let s := add(a, sub(PL48, b))
                r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
            }
            // F_p[X] / (X^5 + X^2 - 1), as `KoalaBear5.mul`.
            function emul(a, b) -> r {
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
                let c8 := mul(a4, b4)
                let c5 := add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1)))
                r := mod(add(add(mul(a0, b0), c5), sub(BIAS, c8)), P)
                let c7 := add(mul(a3, b4), mul(a4, b3))
                r := or(
                    r,
                    shl(
                        96,
                        mod(add(add(add(mul(a0, b2), mul(a1, b1)), add(mul(a2, b0), c7)), add(c8, sub(BIAS, c5))), P)
                    )
                )
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2))
                r := or(r, shl(48, mod(add(add(mul(a0, b1), mul(a1, b0)), c6), P)))
                r := or(
                    r,
                    shl(
                        144,
                        mod(
                            add(
                                add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0))),
                                add(c8, sub(BIAS, c6))
                            ),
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
            function emulb(a, s) -> r {
                r := mulmod(and(a, M48), s, P)
                r := or(r, shl(48, mulmod(and(shr(48, a), M48), s, P)))
                r := or(r, shl(96, mulmod(and(shr(96, a), M48), s, P)))
                r := or(r, shl(144, mulmod(and(shr(144, a), M48), s, P)))
                r := or(r, shl(192, mulmod(shr(192, a), s, P)))
            }
            // Pre-validated little-endian Montgomery opening -> canonical EF5 (`readCalldataCanonicalLE`).
            function opening(off) -> e {
                let w := calldataload(off)
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                e := or(
                    or(
                        or(mulmod(shr(224, w), R_INV, P), shl(48, mulmod(and(shr(192, w), M32), R_INV, P))),
                        shl(96, mulmod(and(shr(160, w), M32), R_INV, P))
                    ),
                    or(
                        shl(144, mulmod(and(shr(128, w), M32), R_INV, P)),
                        shl(192, mulmod(and(shr(96, w), M32), R_INV, P))
                    )
                )
            }
            function elem(arr, i) -> v {
                v := mload(add(arr, shl(5, add(i, 1))))
            }

            let s := add(slots, 32)
            let ip := add(prog, 32)
            for {} 1 {} {
                let w := mload(ip)
                let op := byte(0, w)
                let dst := add(s, shl(5, and(shr(232, w), 0xffff)))
                let a := and(shr(216, w), 0xffff)
                let b := and(shr(200, w), 0xffff)
                switch op
                case 0x12 {
                    mstore(dst, emul(mload(add(s, shl(5, a))), mload(add(s, shl(5, b)))))
                    ip := add(ip, 7)
                }
                case 0x10 {
                    mstore(dst, eadd(mload(add(s, shl(5, a))), mload(add(s, shl(5, b)))))
                    ip := add(ip, 7)
                }
                case 0x11 {
                    mstore(dst, esub(mload(add(s, shl(5, a))), mload(add(s, shl(5, b)))))
                    ip := add(ip, 7)
                }
                case 0x15 {
                    mstore(dst, emulb(mload(add(s, shl(5, a))), and(shr(184, w), M32)))
                    ip := add(ip, 9)
                }
                case 0x16 {
                    mstore(dst, eadd(mload(add(s, shl(5, a))), and(shr(184, w), M32)))
                    ip := add(ip, 9)
                }
                case 0x14 {
                    mstore(dst, emulb(mload(add(s, shl(5, a))), mload(add(s, shl(5, b)))))
                    ip := add(ip, 7)
                }
                case 0x01 {
                    mstore(dst, opening(add(ml, mul(20, a))))
                    ip := add(ip, 5)
                }
                case 0x02 {
                    mstore(dst, opening(add(mn, mul(20, a))))
                    ip := add(ip, 5)
                }
                case 0x20 {
                    acc := eadd(emul(acc, alpha), mload(add(s, shl(5, and(shr(232, w), 0xffff)))))
                    ip := add(ip, 3)
                }
                case 0x13 {
                    mstore(dst, esub(0, mload(add(s, shl(5, a)))))
                    ip := add(ip, 5)
                }
                case 0x18 {
                    mstore(dst, addmod(mload(add(s, shl(5, a))), mload(add(s, shl(5, b))), P))
                    ip := add(ip, 7)
                }
                case 0x19 {
                    mstore(dst, addmod(mload(add(s, shl(5, a))), sub(P, mload(add(s, shl(5, b)))), P))
                    ip := add(ip, 7)
                }
                case 0x1a {
                    mstore(dst, mulmod(mload(add(s, shl(5, a))), mload(add(s, shl(5, b))), P))
                    ip := add(ip, 7)
                }
                case 0x1b {
                    mstore(dst, addmod(0, sub(P, mload(add(s, shl(5, a)))), P))
                    ip := add(ip, 5)
                }
                case 0x03 {
                    mstore(dst, elem(pv, a))
                    ip := add(ip, 5)
                }
                case 0x04 {
                    mstore(dst, elem(periodic, a))
                    ip := add(ip, 5)
                }
                case 0x05 {
                    mstore(dst, elem(al, a))
                    ip := add(ip, 5)
                }
                case 0x06 {
                    mstore(dst, elem(an, a))
                    ip := add(ip, 5)
                }
                case 0x07 {
                    mstore(dst, elem(ch, a))
                    ip := add(ip, 5)
                }
                case 0x08 {
                    mstore(dst, elem(cv, a))
                    ip := add(ip, 5)
                }
                case 0x09 {
                    mstore(dst, first)
                    ip := add(ip, 3)
                }
                case 0x0a {
                    mstore(dst, last)
                    ip := add(ip, 3)
                }
                case 0x0b {
                    mstore(dst, trans)
                    ip := add(ip, 3)
                }
                case 0x0c {
                    mstore(dst, and(shr(200, w), M32))
                    ip := add(ip, 7)
                }
                case 0x0d {
                    let c := mload(add(ip, 3))
                    mstore(
                        dst,
                        or(
                            or(or(shr(224, c), shl(48, and(shr(192, c), M32))), shl(96, and(shr(160, c), M32))),
                            or(shl(144, and(shr(128, c), M32)), shl(192, and(shr(96, c), M32)))
                        )
                    )
                    ip := add(ip, 23)
                }
                case 0x00 { break }
                default {
                    mstore(0x00, 0xd8c48f68) // InvalidInstruction()
                    revert(0x1c, 0x04)
                }
            }
        }
    }
}
