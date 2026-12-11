// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5, M32, M48, M96, MASK_02, PL48} from "../fields/KoalaBear5.sol";
import {UniStarkVerifier} from "./UniStarkVerifier.sol";

/// @title ConstraintProgram
/// @notice Interpreter for an AIR's constraint DAG encoded as register bytecode, for `_evalConstraints`
///         folds too large to emit as Solidity under the 128 KiB code-size limit.
///         `monad_pq_prover::codegen::program` encodes the program and runs the same semantics in Rust; the
///         exporter checks that run against the DAG fold on every proof it exports.
/// @dev Every register holds one canonical `EF5` (a base-field value has zero high coefficients). The
///      header is the format version (1 byte) and eight 16-bit big-endian counts: trace width, next-row width
///      (0 or the trace width), public values, periodic values, aux width, challenges, challenge values,
///      registers. Registers `0..2` are `isFirstRow`, `isLastRow`, `isTransition`, followed by the trace row at
///      zeta [and zeta * g], the public values, the periodic values, the aux row at zeta and zeta * g, the
///      challenges and the challenge values, all filled before the first instruction; the rest are
///      temporaries. Instructions (big-endian; `dst`, `m`, `a`, `b`, `x` are 16-bit registers, `c` 32-bit
///      canonical constants):
///
///      | op | bytes | effect |
///      |---|---|---|
///      | `0x00` | 1 | end: return `acc` |
///      | `0x01` | 7 | `dst = a * b` |
///      | `0x02` | 7 | `dst = a * b0`, `b0` the base coordinate of `b` |
///      | `0x03` | see below | `dst = m * (c + sum x - sum x + sum c x + sum a b - sum a b + sum c a b)` |
///      | `0x04` | 23 | `dst = (c0, .., c4)` |
///      | `0x05` | 5 | `dst = a` |
///
///      `0x03` (`LIN`) is `dst`, `m` (`0xffff`: no multiplier), six one-byte group sizes `n1..n6`, `c`, then the
///      groups in order: `n1` and `n2` registers `x` (added, subtracted), `n3` pairs `(c, x)`, `n4` and `n5`
///      pairs `(a, b)` (added, subtracted), `n6` triples `(c, a, b)`.
///
///      `dst == 0xffff` folds the result instead of storing it: `acc = acc * alpha + v`, in Plonky3's constraint
///      order. Constants are canonical, registers are below the declared count (which `run` allocates, without
///      zeroing it) and every register an instruction reads was written before. The encoder guarantees this, and
///      `monad_pq_prover::codegen::program::validate` re-checks shipped bytecode; it is not re-checked here.
///      Trace openings are range-checked by `UniStarkVerifier` before the fold.
library ConstraintProgram {
    using KoalaBear5 for EF5;

    uint256 private constant P = 0x7f000001;
    uint256 internal constant VERSION = 2;
    uint256 private constant HEADER_BYTES = 17;
    uint256 private constant NONE = 0xffff;

    /// @dev 0x22d55eab
    error InvalidProgram();

    /// @notice Runs `prog` on the constraint inputs `io` and the periodic values `periodic` of a verifier whose
    ///         trace rows are `traceWidth` columns wide.
    function run(
        bytes memory prog,
        UniStarkVerifier.ConstraintInputs memory io,
        EF5[] memory periodic,
        uint256 traceWidth
    ) internal pure returns (EF5 acc) {
        uint256 s = _loadLeaves(prog, io, periodic, traceWidth);
        uint256 mat;
        uint256 ip;
        assembly ("memory-safe") {
            mat := mload(0x40)
            mstore(0x40, add(mat, 0x140))
            ip := add(prog, add(32, HEADER_BYTES))
        }
        KoalaBear5.storeMat(mat, io.alpha);
        unchecked {
            while (true) {
                uint256 w;
                assembly ("memory-safe") {
                    w := mload(ip)
                }
                uint256 op = w >> 248;
                EF5 v;
                if (op == 0x03) {
                    (v, ip) = _lin(s, ip, w);
                } else if (op == 0x01) {
                    v = _reg(s, w >> 216).mul(_reg(s, w >> 200));
                    ip += 7;
                } else if (op == 0x02) {
                    v = _reg(s, w >> 216).mulBase(EF5.unwrap(_reg(s, w >> 200)) & M48);
                    ip += 7;
                } else if (op == 0x05) {
                    v = _reg(s, w >> 216);
                    ip += 5;
                } else if (op == 0x04) {
                    v = _extConst(ip);
                    ip += 23;
                } else if (op == 0x00) {
                    break;
                } else {
                    // forge-lint: disable-next-line(require-revert-in-loop)
                    revert InvalidProgram();
                }
                uint256 dst = (w >> 232) & 0xffff;
                if (dst == NONE) {
                    // forge-lint: disable-next-line(uninitialized-local)
                    acc = KoalaBear5.mulMat(mat, acc).add(v);
                } else {
                    _store(s, dst, v);
                }
            }
        }
    }

    /// @dev Checks the header against the inputs, allocates the registers and fills the leaf registers. The trace
    ///      width must be the verifier's, and an opened next row must be the one right after the local row (as
    ///      `UniStarkVerifier` lays them out), so trace leaves never read other openings.
    function _loadLeaves(
        bytes memory prog,
        UniStarkVerifier.ConstraintInputs memory io,
        EF5[] memory periodic,
        uint256 traceWidth
    ) private pure returns (uint256 s) {
        uint256 h;
        assembly ("memory-safe") {
            h := mload(add(prog, 32))
        }
        uint256 width = (h >> 232) & 0xffff;
        uint256 nextWidth = (h >> 216) & 0xffff;
        uint256 numSlots = (h >> 120) & 0xffff;
        if (
            prog.length <= HEADER_BYTES || h >> 248 != VERSION || width != traceWidth
                || (nextWidth != 0 && nextWidth != width) || (nextWidth != 0) != (io.mainNext != 0)
                || (nextWidth != 0 && io.mainNext != io.mainLocal + 20 * width)
                || io.publicValues.length != (h >> 200) & 0xffff || periodic.length != (h >> 184) & 0xffff
                || io.auxLocal.length != (h >> 168) & 0xffff || io.auxNext.length != io.auxLocal.length
                || io.challenges.length != (h >> 152) & 0xffff || io.challengeValues.length != (h >> 136) & 0xffff
        ) revert InvalidProgram();
        uint256 numLeaves = 3 + width + nextWidth + io.publicValues.length + periodic.length + 2 * io.auxLocal.length
            + io.challenges.length + io.challengeValues.length;
        if (numSlots < numLeaves) revert InvalidProgram();
        assembly ("memory-safe") {
            s := mload(0x40)
            mstore(0x40, add(s, shl(5, numSlots)))
        }
        _store(s, 0, io.isFirstRow);
        _store(s, 1, io.isLastRow);
        _store(s, 2, io.isTransition);
        uint256 pos = (_row(_row(s + 96, io.mainLocal, width), io.mainNext, nextWidth) - s) >> 5;
        uint256[] memory pv = io.publicValues;
        unchecked {
            for (uint256 i = 0; i < pv.length; ++i) {
                _store(s, pos++, EF5.wrap(pv[i]));
            }
        }
        pos = _copy(s, pos, periodic);
        pos = _copy(s, pos, io.auxLocal);
        pos = _copy(s, pos, io.auxNext);
        pos = _copy(s, pos, io.challenges);
        _copy(s, pos, io.challengeValues);
    }

    /// @dev `LIN` at `ip` (first word `w`). The constant and the unit terms (registers and products, each
    ///      canonical) accumulate in the packed 48-bit coefficient lanes: at most 1020 of them keep each lane
    ///      `< 2^41`. Coefficients 0 and 2, 1 and 3, and 4 are then split into two accumulators with 96-bit
    ///      spacing and a scalar one, where each scaled term adds `< 2^62` per coefficient: after at most 510 of
    ///      them every coefficient is `< 2^71 < 2^96`, so nothing carries and one reduction per coefficient is
    ///      exact. Empty groups cost one test each.
    function _lin(uint256 s, uint256 ip, uint256 w) private pure returns (EF5 r, uint256 p) {
        uint256 u;
        uint256 e = 0;
        uint256 o = 0;
        uint256 l4 = 0;
        assembly ("memory-safe") {
            p := add(ip, 15)
            u := and(shr(136, w), M32)
            for { let end := add(p, shl(1, byte(5, w))) } lt(p, end) { p := add(p, 2) } {
                u := add(u, mload(add(s, shl(5, shr(240, mload(p))))))
            }
            for { let end := add(p, shl(1, byte(6, w))) } lt(p, end) { p := add(p, 2) } {
                u := add(u, sub(PL48, mload(add(s, shl(5, shr(240, mload(p)))))))
            }
            for { let end := add(p, mul(6, byte(7, w))) } lt(p, end) { p := add(p, 6) } {
                let t := mload(p)
                let c := shr(224, t)
                let x := mload(add(s, shl(5, and(shr(208, t), 0xffff))))
                e := add(e, mul(c, and(x, MASK_02)))
                o := add(o, mul(c, and(shr(48, x), MASK_02)))
                l4 := add(l4, mul(c, shr(192, x)))
            }
        }
        if ((w >> 168) & 0xffffff != 0) (p, u, e, o, l4) = _products(s, p, w, u, e, o, l4);
        assembly ("memory-safe") {
            e := add(e, and(u, MASK_02))
            o := add(o, and(shr(48, u), MASK_02))
            l4 := add(l4, shr(192, u))
            r := or(
                or(or(mod(and(e, M96), P), shl(48, mod(and(o, M96), P))), shl(96, mod(shr(96, e), P))),
                or(shl(144, mod(shr(96, o), P)), shl(192, mod(l4, P)))
            )
        }
        uint256 m = (w >> 216) & 0xffff;
        if (m != NONE) r = _reg(s, m).mul(r);
    }

    /// @dev The product groups of the `LIN` with first word `w`, from `p`: `n4` added and `n5` subtracted `(a, b)`
    ///      into the lanes `u`, then `n6` scaled `(c, a, b)` into the split accumulators.
    function _products(uint256 s, uint256 p, uint256 w, uint256 u, uint256 e, uint256 o, uint256 l4)
        private
        pure
        returns (uint256, uint256, uint256, uint256, uint256)
    {
        unchecked {
            for (uint256 end = p + 4 * ((w >> 184) & 0xff); p != end; p += 4) {
                (EF5 a, EF5 b) = _pair(s, p);
                u += EF5.unwrap(a.mul(b));
            }
            for (uint256 end = p + 4 * ((w >> 176) & 0xff); p != end; p += 4) {
                (EF5 a, EF5 b) = _pair(s, p);
                u += PL48 - EF5.unwrap(a.mul(b));
            }
            for (uint256 end = p + 8 * ((w >> 168) & 0xff); p != end; p += 8) {
                uint256 c;
                (EF5 a, EF5 b) = _pair(s, p + 4);
                assembly ("memory-safe") {
                    c := shr(224, mload(p))
                }
                EF5 x = a.mul(b);
                assembly ("memory-safe") {
                    e := add(e, mul(c, and(x, MASK_02)))
                    o := add(o, mul(c, and(shr(48, x), MASK_02)))
                    l4 := add(l4, mul(c, shr(192, x)))
                }
            }
        }
        return (p, u, e, o, l4);
    }

    /// @dev The registers named by the two 16-bit indices at `p`.
    function _pair(uint256 s, uint256 p) private pure returns (EF5 a, EF5 b) {
        assembly ("memory-safe") {
            let t := mload(p)
            a := mload(add(s, shl(5, shr(240, t))))
            b := mload(add(s, shl(5, and(shr(224, t), 0xffff))))
        }
    }

    /// @dev Converts the `n` openings at calldata `src` (validated by `UniStarkVerifier`) into the registers from
    ///      memory `dst`; returns the address past the last.
    function _row(uint256 dst, uint256 src, uint256 n) private pure returns (uint256) {
        unchecked {
            for (uint256 end = src + 20 * n; src != end; src += 20) {
                EF5 v = KoalaBear5.readCalldataCanonicalLE(src);
                assembly ("memory-safe") {
                    mstore(dst, v)
                }
                dst += 32;
            }
        }
        return dst;
    }

    function _extConst(uint256 ip) private pure returns (EF5 v) {
        assembly ("memory-safe") {
            let c := mload(add(ip, 3))
            v := or(
                or(or(shr(224, c), shl(48, and(shr(192, c), M32))), shl(96, and(shr(160, c), M32))),
                or(shl(144, and(shr(128, c), M32)), shl(192, and(shr(96, c), M32)))
            )
        }
    }

    function _reg(uint256 s, uint256 i) private pure returns (EF5 v) {
        assembly ("memory-safe") {
            v := mload(add(s, shl(5, and(i, 0xffff))))
        }
    }

    function _store(uint256 s, uint256 i, EF5 v) private pure {
        assembly ("memory-safe") {
            mstore(add(s, shl(5, i)), v)
        }
    }

    function _copy(uint256 s, uint256 pos, EF5[] memory src) private pure returns (uint256) {
        unchecked {
            for (uint256 i = 0; i < src.length; ++i) {
                _store(s, pos++, src[i]);
            }
        }
        return pos;
    }
}
