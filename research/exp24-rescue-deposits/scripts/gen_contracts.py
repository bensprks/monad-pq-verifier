#!/usr/bin/env python3
"""Generate Experiment 24 Rescue-Prime deposit contracts & tests.

Generates:
  - src/RescueHinted.sol      (Idea 1: calldata-hinted inverse S-box + scalar MDS)
  - src/RescueHintedSwar.sol  (Idea 2: calldata-hinted inverse S-box + 3-lane 85-bit SWAR MDS)
  - src/RescueMitm.sol        (Idea 1b: meet-in-the-middle round hints + scalar MDS, for comparison)
  - src/RescueTrees.sol       (depth-32 single-insert trees + compression benches for Ideas 1, 2, 1b)
  - src/RescueBatch.sol       (L0 -> L1 batched compaction pools B=32, B=64 for Ideas 1 and 2)
  - test/RescueExp24.t.sol    (differential tests, P-1 boundary overflow tests, structured mutations)
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "rescue"))
from rescue_ref import ALPHA, BETA, P, ROUNDS, TEST_VECTORS, Rescue, matvec  # noqa: E402

R = Rescue(16)
T = 16
H = 8  # L0 epochs kept (matches Exp 20 & Exp 23)


def pack8(elems):
    assert len(elems) == 8
    out = 0
    for i, v in enumerate(elems):
        assert 0 <= v < P
        out |= v << (32 * (7 - i))
    return out


def unpack8(word):
    return [(word >> (32 * (7 - i))) & 0xFFFFFFFF for i in range(8)]


def permute_with_hints(state):
    """Run Rescue-Prime permutation and return (out_state, hints_bytes, mitm_hints_bytes)."""
    x = list(state)
    hints = bytearray()
    mitm_hints = bytearray()
    for r in range(ROUNDS):
        # Step 1: x^3, M, rc[2r]
        x = matvec(R.m, [pow(v, ALPHA, P) for v in x])
        x = [(a + b) % P for a, b in zip(x, R.rc[2 * r])]
        # Step 2: y = x^(1/3)
        y = [pow(v, BETA, P) for v in x]
        hints += pack8(y[:8]).to_bytes(32, "big")
        hints += pack8(y[8:]).to_bytes(32, "big")
        x = matvec(R.m, y)
        x = [(a + b) % P for a, b in zip(x, R.rc[2 * r + 1])]
        mitm_hints += pack8(x[:8]).to_bytes(32, "big")
        mitm_hints += pack8(x[8:]).to_bytes(32, "big")
    return x, bytes(hints), bytes(mitm_hints)


def compress_with_hints(left, right):
    a = unpack8(left)
    out, hints, mitm_hints = permute_with_hints(a + unpack8(right))
    return pack8([(out[i] + a[i]) % P for i in range(8)]), hints, mitm_hints


def pack3_85(a0, a1=0, a2=0):
    return a0 | (a1 << 85) | (a2 << 170)


def check_swar_bounds():
    """Formally verify no 85-bit lane can ever overflow even if all inputs are P - 1."""
    max_in = P - 1
    for a in range(T):
        s = sum(R.m[a][b] * max_in for b in range(T)) + max_in
        assert s < (1 << 66) < (1 << 85), f"row {a} overflow: {s.bit_length()} bits"


def rc_scalar_hex():
    """16 steps x 2 words (8 x uint32 big-endian per word) = 1,024 bytes."""
    buf = bytearray()
    for s in range(2 * ROUNDS):
        buf += pack8(R.rc[s][:8]).to_bytes(32, "big")
        buf += pack8(R.rc[s][8:]).to_bytes(32, "big")
    return buf.hex()


def rc_mitm_hex():
    """16 steps x 2 words: even steps hold +rc[2r], odd steps hold (P - rc[2r+1]) mod P."""
    buf = bytearray()
    for r in range(ROUNDS):
        buf += pack8(R.rc[2 * r][:8]).to_bytes(32, "big")
        buf += pack8(R.rc[2 * r][8:]).to_bytes(32, "big")
        neg = [(P - c) % P for c in R.rc[2 * r + 1]]
        buf += pack8(neg[:8]).to_bytes(32, "big")
        buf += pack8(neg[8:]).to_bytes(32, "big")
    return buf.hex()


def rc_swar_hex():
    """16 steps x 6 words (3-lane 85-bit packed round constants) = 3,072 bytes."""
    buf = bytearray()
    for s in range(2 * ROUNDS):
        rc = R.rc[s]
        words = [
            pack3_85(rc[0], rc[1], rc[2]),
            pack3_85(rc[3], rc[4], rc[5]),
            pack3_85(rc[6], rc[7], rc[8]),
            pack3_85(rc[9], rc[10], rc[11]),
            pack3_85(rc[12], rc[13], rc[14]),
            rc[15],
        ]
        for w in words:
            buf += w.to_bytes(32, "big")
    return buf.hex()


def yul_hint_verify_loop_body():
    """Verify 16 inverse-S-box hints for round `r` at `add(hintOff, shl(6, r))`."""
    lines = [
        "{",
        "    let hPtr := add(hintOff, shl(6, r))",
        "    let w0 := calldataload(hPtr)",
        "    let w1 := calldataload(add(hPtr, 32))",
        "    bad := or(bad, and(or(w0, add(w0, MBIAS)), M80))",
        "    bad := or(bad, and(or(w1, add(w1, MBIAS)), M80))",
    ]
    for i in range(8):
        sh = 32 * (7 - i)
        expr = f"shr({sh}, w0)" if sh > 0 else "w0"
        if i > 0:
            expr = f"and({expr}, 0xffffffff)"
        lines.append(
            f"    {{ let y := {expr} "
            f"bad := or(bad, xor(mulmod(mulmod(y, y, p), y, p), mload(add(st, {32 * i})))) "
            f"mstore(add(t, {32 * i}), y) }}"
        )
    for i in range(8):
        sh = 32 * (7 - i)
        expr = f"shr({sh}, w1)" if sh > 0 else "w1"
        if i > 0:
            expr = f"and({expr}, 0xffffffff)"
        lines.append(
            f"    {{ let y := {expr} "
            f"bad := or(bad, xor(mulmod(mulmod(y, y, p), y, p), mload(add(st, {32 * (i + 8)})))) "
            f"mstore(add(t, {32 * (i + 8)}), y) }}"
        )
    lines.append("}")
    return lines


def yul_cube_block():
    return [
        f"{{ let v := mload(add(st, {32 * i})) mstore(add(t, {32 * i}), mulmod(mulmod(v, v, p), v, p)) }}"
        for i in range(T)
    ]


def scalar_matvec_with_rc_fn(mat, fn_name="matvecRc"):
    """Scalar matvec(src, dst, rcStepPtr): computes dst[a] = (sum_b M[a][b]*src[b] + rc[a]) mod P."""
    lines = [
        f"function {fn_name}(src, dst, rcStepPtr) {{",
        "    let p := 0x7f000001",
        "    let c0 := mload(rcStepPtr)",
        "    let c1 := mload(add(rcStepPtr, 32))",
        "    let acc := 0",
    ]
    for a in range(T):
        terms = [f"mul(mload(add(src, {32 * b})), {mat[a][b]:#x})" for b in range(T)]
        lines.append(f"    acc := {terms[0]}")
        for term in terms[1:]:
            lines.append(f"    acc := add(acc, {term})")
        cw = "c0" if a < 8 else "c1"
        lane = a if a < 8 else a - 8
        sh = 32 * (7 - lane)
        rc_expr = f"shr({sh}, {cw})" if sh > 0 else cw
        if lane > 0:
            rc_expr = f"and({rc_expr}, 0xffffffff)"
        lines.append(f"    mstore(add(dst, {32 * a}), addmod(acc, {rc_expr}, p))")
    lines.append("}")
    return lines


def gen_rescue_hinted_sol():
    """Idea 1: Calldata-hinted inverse S-box + scalar MDS (looped 8 rounds)."""
    mv = scalar_matvec_with_rc_fn(R.m, "matvecRc")

    def make_body(compress_only):
        body = [
            "let p := 0x7f000001",
            "let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000",
            "let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff",
            "let t := mload(0x40)",
            "let bad := 0",
        ]
        if compress_only:
            body += [
                "bad := or(and(or(left, add(left, MBIAS)), M80), and(or(right, add(right, MBIAS)), M80))",
                "let st := add(t, 512)",
            ]
            for i in range(8):
                sh = 32 * (7 - i)
                l_expr = f"shr({sh}, left)" if sh > 0 else "left"
                r_expr = f"shr({sh}, right)" if sh > 0 else "right"
                if i > 0:
                    l_expr = f"and({l_expr}, 0xffffffff)"
                    r_expr = f"and({r_expr}, 0xffffffff)"
                body.append(f"mstore(add(st, {32 * i}), {l_expr})")
                body.append(f"mstore(add(st, {32 * (i + 8)}), {r_expr})")
        body.append("for { let r := 0 } lt(r, 8) { r := add(r, 1) } {")
        body += ["    " + ln for ln in yul_cube_block()]
        body.append("    matvecRc(t, st, add(rcPtr, shl(7, r)))")
        body += ["    " + ln for ln in yul_hint_verify_loop_body()]
        body.append("    matvecRc(t, st, add(rcPtr, add(shl(7, r), 64)))")
        body.append("}")
        body.append("if bad { revert(0, 0) }")
        if compress_only:
            body.append("out := 0")
            for i in range(8):
                sh = 32 * (7 - i)
                l_expr = f"shr({sh}, left)" if sh > 0 else "left"
                if i > 0:
                    l_expr = f"and({l_expr}, 0xffffffff)"
                val = f"addmod(mload(add(st, {32 * i})), {l_expr}, p)"
                if sh > 0:
                    body.append(f"out := or(out, shl({sh}, {val}))")
                else:
                    body.append(f"out := or(out, {val})")
        return body

    perm_lines = "\n".join("            " + ln for ln in (mv + make_body(False)))
    comp_lines = "\n".join("            " + ln for ln in (mv + make_body(True)))

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Experiment 24 (Idea 1): Rescue-Prime-KoalaBear-16 with calldata-hinted inverse S-box
/// verification (`y < P` SWAR canonical check + `y^3 == state mod P`) and scalar MDS matvec.
library RescueHinted {{
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant RC = hex"{rc_scalar_hex()}";

    function loadRc() internal pure returns (uint256 rcPtr) {{
        bytes memory rc = RC;
        assembly ("memory-safe") {{
            rcPtr := add(rc, 32)
        }}
    }}

    function permuteAt(uint256[16] memory st, uint256 hintOff, uint256 rcPtr) internal pure {{
        assembly ("memory-safe") {{
{perm_lines}
        }}
    }}

    function compressAt(uint256 left, uint256 right, uint256 hintOff, uint256 rcPtr)
        internal
        pure
        returns (uint256 out)
    {{
        assembly ("memory-safe") {{
{comp_lines}
        }}
    }}
}}
"""


def swar_matvec_cube_rc_fn(fn_name="matvecCubeRc"):
    """Fused in-place Step 1: cubes s[b]^3 mod P on the fly and accumulates 3-lane 85-bit SWAR MDS."""
    lines = [
        f"function {fn_name}(s, rcStepPtr) {{",
        "    let a0 := mload(rcStepPtr)",
        "    let a1 := mload(add(rcStepPtr, 32))",
        "    let a2 := mload(add(rcStepPtr, 64))",
        "    let a3 := mload(add(rcStepPtr, 96))",
        "    let a4 := mload(add(rcStepPtr, 128))",
        "    let a5 := mload(add(rcStepPtr, 160))",
    ]
    for b in range(T):
        k0 = pack3_85(R.m[0][b], R.m[1][b], R.m[2][b])
        k1 = pack3_85(R.m[3][b], R.m[4][b], R.m[5][b])
        k2 = pack3_85(R.m[6][b], R.m[7][b], R.m[8][b])
        k3 = pack3_85(R.m[9][b], R.m[10][b], R.m[11][b])
        k4 = pack3_85(R.m[12][b], R.m[13][b], R.m[14][b])
        k5 = R.m[15][b]
        load_expr = "mload(s)" if b == 0 else f"mload(add(s, {32 * b}))"
        lines += [
            f"    {{ let v := {load_expr}",
            "      v := mulmod(mulmod(v, v, 0x7f000001), v, 0x7f000001)",
            f"      a0 := add(a0, mul(v, {k0:#x}))",
            f"      a1 := add(a1, mul(v, {k1:#x}))",
            f"      a2 := add(a2, mul(v, {k2:#x}))",
            f"      a3 := add(a3, mul(v, {k3:#x}))",
            f"      a4 := add(a4, mul(v, {k4:#x}))",
            f"      a5 := add(a5, mul(v, {k5:#x})) }}",
        ]
    lines += [
        "    let p := 0x7f000001",
        "    let m85 := 0x1fffffffffffffffffffff",
    ]
    for g in range(5):
        ag = f"a{g}"
        lines += [
            f"    mstore(add(s, {32 * (3 * g)}), mod(and({ag}, m85), p))",
            f"    mstore(add(s, {32 * (3 * g + 1)}), mod(and(shr(85, {ag}), m85), p))",
            f"    mstore(add(s, {32 * (3 * g + 2)}), mod(shr(170, {ag}), p))",
        ]
    lines += [
        "    mstore(add(s, 480), mod(a5, p))",
        "}",
    ]
    return lines


def swar_matvec_hint_rc_fn(fn_name="matvecHintRc", eight_only=False):
    """Fused in-place Step 2: reads 16 uint32 hints, SWAR-checks < P, verifies y^3 == s[b], and
    accumulates 3-lane 85-bit SWAR MDS directly without touching a scratch array."""
    if not eight_only:
        lines = [
            f"function {fn_name}(s, hPtr, rcStepPtr) -> bad {{",
            "    let a0 := mload(rcStepPtr)",
            "    let a1 := mload(add(rcStepPtr, 32))",
            "    let a2 := mload(add(rcStepPtr, 64))",
            "    let a3 := mload(add(rcStepPtr, 96))",
            "    let a4 := mload(add(rcStepPtr, 128))",
            "    let a5 := mload(add(rcStepPtr, 160))",
            "    {",
            "        let w := calldataload(hPtr)",
            "        bad := and(or(w, add(w, 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff)), 0x8000000080000000800000008000000080000000800000008000000080000000)",
        ]
        for b in range(8):
            k0 = pack3_85(R.m[0][b], R.m[1][b], R.m[2][b])
            k1 = pack3_85(R.m[3][b], R.m[4][b], R.m[5][b])
            k2 = pack3_85(R.m[6][b], R.m[7][b], R.m[8][b])
            k3 = pack3_85(R.m[9][b], R.m[10][b], R.m[11][b])
            k4 = pack3_85(R.m[12][b], R.m[13][b], R.m[14][b])
            k5 = R.m[15][b]
            sh = 32 * (7 - b)
            y_expr = f"shr({sh}, w)" if sh > 0 else "w"
            if b > 0:
                y_expr = f"and({y_expr}, 0xffffffff)"
            st_expr = "mload(s)" if b == 0 else f"mload(add(s, {32 * b}))"
            lines += [
                f"        {{ let y := {y_expr}",
                f"          bad := or(bad, xor(mulmod(mulmod(y, y, 0x7f000001), y, 0x7f000001), {st_expr}))",
                f"          a0 := add(a0, mul(y, {k0:#x}))",
                f"          a1 := add(a1, mul(y, {k1:#x}))",
                f"          a2 := add(a2, mul(y, {k2:#x}))",
                f"          a3 := add(a3, mul(y, {k3:#x}))",
                f"          a4 := add(a4, mul(y, {k4:#x}))",
                f"          a5 := add(a5, mul(y, {k5:#x})) }}",
            ]
        lines += [
            "    }",
            "    {",
            "        let w := calldataload(add(hPtr, 32))",
            "        bad := or(bad, and(or(w, add(w, 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff)), 0x8000000080000000800000008000000080000000800000008000000080000000))",
        ]
        for j in range(8):
            b = j + 8
            k0 = pack3_85(R.m[0][b], R.m[1][b], R.m[2][b])
            k1 = pack3_85(R.m[3][b], R.m[4][b], R.m[5][b])
            k2 = pack3_85(R.m[6][b], R.m[7][b], R.m[8][b])
            k3 = pack3_85(R.m[9][b], R.m[10][b], R.m[11][b])
            k4 = pack3_85(R.m[12][b], R.m[13][b], R.m[14][b])
            k5 = R.m[15][b]
            sh = 32 * (7 - j)
            y_expr = f"shr({sh}, w)" if sh > 0 else "w"
            if j > 0:
                y_expr = f"and({y_expr}, 0xffffffff)"
            st_expr = f"mload(add(s, {32 * b}))"
            lines += [
                f"        {{ let y := {y_expr}",
                f"          bad := or(bad, xor(mulmod(mulmod(y, y, 0x7f000001), y, 0x7f000001), {st_expr}))",
                f"          a0 := add(a0, mul(y, {k0:#x}))",
                f"          a1 := add(a1, mul(y, {k1:#x}))",
                f"          a2 := add(a2, mul(y, {k2:#x}))",
                f"          a3 := add(a3, mul(y, {k3:#x}))",
                f"          a4 := add(a4, mul(y, {k4:#x}))",
                f"          a5 := add(a5, mul(y, {k5:#x})) }}",
            ]
        lines += [
            "    }",
            "    let p := 0x7f000001",
            "    let m85 := 0x1fffffffffffffffffffff",
        ]
        for g in range(5):
            ag = f"a{g}"
            lines += [
                f"    mstore(add(s, {32 * (3 * g)}), mod(and({ag}, m85), p))",
                f"    mstore(add(s, {32 * (3 * g + 1)}), mod(and(shr(85, {ag}), m85), p))",
                f"    mstore(add(s, {32 * (3 * g + 2)}), mod(shr(170, {ag}), p))",
            ]
        lines += [
            "    mstore(add(s, 480), mod(a5, p))",
            "}",
        ]
        return lines
    else:
        lines = [
            f"function {fn_name}(s, hPtr, rcStepPtr, ffLeft) -> res, bad {{",
            "    let a0 := mload(rcStepPtr)",
            "    let a1 := mload(add(rcStepPtr, 32))",
            "    let a2 := mload(add(rcStepPtr, 64))",
            "    {",
            "        let w := calldataload(hPtr)",
            "        bad := and(or(w, add(w, 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff)), 0x8000000080000000800000008000000080000000800000008000000080000000)",
        ]
        for b in range(8):
            k0 = pack3_85(R.m[0][b], R.m[1][b], R.m[2][b])
            k1 = pack3_85(R.m[3][b], R.m[4][b], R.m[5][b])
            k2 = pack3_85(R.m[6][b], R.m[7][b], 0)
            sh = 32 * (7 - b)
            y_expr = f"shr({sh}, w)" if sh > 0 else "w"
            if b > 0:
                y_expr = f"and({y_expr}, 0xffffffff)"
            st_expr = "mload(s)" if b == 0 else f"mload(add(s, {32 * b}))"
            lines += [
                f"        {{ let y := {y_expr}",
                f"          bad := or(bad, xor(mulmod(mulmod(y, y, 0x7f000001), y, 0x7f000001), {st_expr}))",
                f"          a0 := add(a0, mul(y, {k0:#x}))",
                f"          a1 := add(a1, mul(y, {k1:#x}))",
                f"          a2 := add(a2, mul(y, {k2:#x})) }}",
            ]
        lines += [
            "    }",
            "    {",
            "        let w := calldataload(add(hPtr, 32))",
            "        bad := or(bad, and(or(w, add(w, 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff)), 0x8000000080000000800000008000000080000000800000008000000080000000))",
        ]
        for j in range(8):
            b = j + 8
            k0 = pack3_85(R.m[0][b], R.m[1][b], R.m[2][b])
            k1 = pack3_85(R.m[3][b], R.m[4][b], R.m[5][b])
            k2 = pack3_85(R.m[6][b], R.m[7][b], 0)
            sh = 32 * (7 - j)
            y_expr = f"shr({sh}, w)" if sh > 0 else "w"
            if j > 0:
                y_expr = f"and({y_expr}, 0xffffffff)"
            st_expr = f"mload(add(s, {32 * b}))"
            lines += [
                f"        {{ let y := {y_expr}",
                f"          bad := or(bad, xor(mulmod(mulmod(y, y, 0x7f000001), y, 0x7f000001), {st_expr}))",
                f"          a0 := add(a0, mul(y, {k0:#x}))",
                f"          a1 := add(a1, mul(y, {k1:#x}))",
                f"          a2 := add(a2, mul(y, {k2:#x})) }}",
            ]
        lines += [
            "    }",
            "    let p := 0x7f000001",
            "    let m85 := 0x1fffffffffffffffffffff",
            "    res := shl(224, mod(add(and(a0, m85), shr(224, ffLeft)), p))",
            "    res := or(res, shl(192, mod(add(and(shr(85, a0), m85), and(shr(192, ffLeft), 0xffffffff)), p)))",
            "    res := or(res, shl(160, mod(add(shr(170, a0), and(shr(160, ffLeft), 0xffffffff)), p)))",
            "    res := or(res, shl(128, mod(add(and(a1, m85), and(shr(128, ffLeft), 0xffffffff)), p)))",
            "    res := or(res, shl(96, mod(add(and(shr(85, a1), m85), and(shr(96, ffLeft), 0xffffffff)), p)))",
            "    res := or(res, shl(64, mod(add(shr(170, a1), and(shr(64, ffLeft), 0xffffffff)), p)))",
            "    res := or(res, shl(32, mod(add(and(a2, m85), and(shr(32, ffLeft), 0xffffffff)), p)))",
            "    res := or(res, mod(add(and(shr(85, a2), m85), and(ffLeft, 0xffffffff)), p))",
            "}",
        ]
        return lines


def gen_rescue_swar_sol():
    """Idea 2: Fused in-place calldata-hinted inverse S-box + column-major 3-lane 85-bit SWAR MDS."""
    mv_cube = swar_matvec_cube_rc_fn("matvecCubeRc")
    mv_hint = swar_matvec_hint_rc_fn("matvecHintRc", eight_only=False)
    mv_hint8 = swar_matvec_hint_rc_fn("matvecHint8Rc", eight_only=True)

    def make_body(compress_only):
        body = ["let bad := 0"]
        if compress_only:
            body += [
                "let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000",
                "let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff",
                "bad := or(and(or(left, add(left, MBIAS)), M80), and(or(right, add(right, MBIAS)), M80))",
                "let st := mload(0x40)",
            ]
            for i in range(8):
                sh = 32 * (7 - i)
                l_expr = f"shr({sh}, left)" if sh > 0 else "left"
                r_expr = f"shr({sh}, right)" if sh > 0 else "right"
                if i > 0:
                    l_expr = f"and({l_expr}, 0xffffffff)"
                    r_expr = f"and({r_expr}, 0xffffffff)"
                body.append(f"mstore(add(st, {32 * i}), {l_expr})")
                body.append(f"mstore(add(st, {32 * (i + 8)}), {r_expr})")
        rounds_loop = 7 if compress_only else 8
        body.append(f"for {{ let r := 0 }} lt(r, {rounds_loop}) {{ r := add(r, 1) }} {{")
        body.append("    let rcBase := add(rcPtr, mul(r, 384))")
        body.append("    matvecCubeRc(st, rcBase)")
        body.append("    bad := or(bad, matvecHintRc(st, add(hintOff, shl(6, r)), add(rcBase, 192)))")
        body.append("}")
        if compress_only:
            body.append("matvecCubeRc(st, add(rcPtr, 2688))")
            body.append("let b7 := 0")
            body.append("out, b7 := matvecHint8Rc(st, add(hintOff, 448), add(rcPtr, 2880), left)")
            body.append("bad := or(bad, b7)")
        body.append("if bad { revert(0, 0) }")
        return body

    perm_lines = "\n".join("            " + ln for ln in (mv_cube + mv_hint + make_body(False)))
    comp_lines = "\n".join("            " + ln for ln in (mv_cube + mv_hint + mv_hint8 + make_body(True)))

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Experiment 24 (Idea 2): Rescue-Prime-KoalaBear-16 with calldata-hinted inverse S-box
/// verification (`y < P` SWAR canonical check + `y^3 == state mod P`) and column-major 3-lane
/// 85-bit SWAR MDS matrix-vector multiplication.
///
/// Overflow proof: every state/matrix element is <= P - 1 = 0x7f000000 < 2^31.
/// Each 16-term dot product plus round constant is <= 16 * (P - 1)^2 + (P - 1) < 2^66 < 2^85,
/// leaving 19+ bits of headroom per 85-bit slot (zero cross-lane carry).
library RescueHintedSwar {{
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant RC = hex"{rc_swar_hex()}";

    function loadRc() internal pure returns (uint256 rcPtr) {{
        bytes memory rc = RC;
        assembly ("memory-safe") {{
            rcPtr := add(rc, 32)
        }}
    }}

    function permuteAt(uint256[16] memory st, uint256 hintOff, uint256 rcPtr) internal pure {{
        assembly ("memory-safe") {{
{perm_lines}
        }}
    }}

    function compressAt(uint256 left, uint256 right, uint256 hintOff, uint256 rcPtr)
        internal
        pure
        returns (uint256 out)
    {{
        assembly ("memory-safe") {{
{comp_lines}
        }}
    }}
}}
"""


def gen_rescue_mitm_sol():
    """Idea 1b: Meet-in-the-middle round hints (hints are post-round states X_{r+1}) + scalar MDS."""
    mv_m = scalar_matvec_with_rc_fn(R.m, "matvecMRc")
    # Plain M^-1 matvec without rc (rc was subtracted before)
    mv_inv = [
        "function matvecMinv(src, dst) {",
        "    let p := 0x7f000001",
        "    let acc := 0",
    ]
    for a in range(T):
        terms = [f"mul(mload(add(src, {32 * b})), {R.m_inv[a][b]:#x})" for b in range(T)]
        mv_inv.append(f"    acc := {terms[0]}")
        for term in terms[1:]:
            mv_inv.append(f"    acc := add(acc, {term})")
        mv_inv.append(f"    mstore(add(dst, {32 * a}), mod(acc, p))")
    mv_inv.append("}")

    body = [
        "let p := 0x7f000001",
        "let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000",
        "let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff",
        "let t := mload(0x40)",
        "let st := add(t, 512)",
        "let z := add(t, 1024)",
        "let bad := or(and(or(left, add(left, MBIAS)), M80), and(or(right, add(right, MBIAS)), M80))",
    ]
    for i in range(8):
        sh = 32 * (7 - i)
        l_expr = f"shr({sh}, left)" if sh > 0 else "left"
        r_expr = f"shr({sh}, right)" if sh > 0 else "right"
        if i > 0:
            l_expr = f"and({l_expr}, 0xffffffff)"
            r_expr = f"and({r_expr}, 0xffffffff)"
        body.append(f"mstore(add(st, {32 * i}), {l_expr})")
        body.append(f"mstore(add(st, {32 * (i + 8)}), {r_expr})")

    body.append("for { let r := 0 } lt(r, 8) { r := add(r, 1) } {")
    body += ["    " + ln for ln in yul_cube_block()]
    body.append("    matvecMRc(t, st, add(rcPtr, shl(7, r)))")
    body += [
        "    {",
        "        let hPtr := add(hintOff, shl(6, r))",
        "        let w0 := calldataload(hPtr)",
        "        let w1 := calldataload(add(hPtr, 32))",
        "        bad := or(bad, and(or(w0, add(w0, MBIAS)), M80))",
        "        bad := or(bad, and(or(w1, add(w1, MBIAS)), M80))",
        "        let cPtr := add(rcPtr, add(shl(7, r), 64))",
        "        let c0 := mload(cPtr)",
        "        let c1 := mload(add(cPtr, 32))",
    ]
    for i in range(8):
        sh = 32 * (7 - i)
        x_expr = f"shr({sh}, w0)" if sh > 0 else "w0"
        c_expr = f"shr({sh}, c0)" if sh > 0 else "c0"
        if i > 0:
            x_expr = f"and({x_expr}, 0xffffffff)"
            c_expr = f"and({c_expr}, 0xffffffff)"
        body.append(f"        {{ let xn := {x_expr} mstore(add(t, {32 * i}), addmod(xn, {c_expr}, p)) mstore(add(z, {32 * i}), xn) }}")
    for i in range(8):
        sh = 32 * (7 - i)
        x_expr = f"shr({sh}, w1)" if sh > 0 else "w1"
        c_expr = f"shr({sh}, c1)" if sh > 0 else "c1"
        if i > 0:
            x_expr = f"and({x_expr}, 0xffffffff)"
            c_expr = f"and({c_expr}, 0xffffffff)"
        body.append(f"        {{ let xn := {x_expr} mstore(add(t, {32 * (i + 8)}), addmod(xn, {c_expr}, p)) mstore(add(z, {32 * (i + 8)}), xn) }}")
    body.append("    }")
    body.append("    let mv := add(z, 512)")
    body.append("    matvecMinv(t, mv)")
    for i in range(T):
        body.append(
            f"    {{ let v := mload(add(mv, {32 * i})) "
            f"bad := or(bad, xor(mulmod(mulmod(v, v, p), v, p), mload(add(st, {32 * i})))) "
            f"mstore(add(st, {32 * i}), mload(add(z, {32 * i}))) }}"
        )
    body.append("}")
    body.append("if bad { revert(0, 0) }")
    body.append("out := 0")
    for i in range(8):
        sh = 32 * (7 - i)
        l_expr = f"shr({sh}, left)" if sh > 0 else "left"
        if i > 0:
            l_expr = f"and({l_expr}, 0xffffffff)"
        val = f"addmod(mload(add(st, {32 * i})), {l_expr}, p)"
        if sh > 0:
            body.append(f"out := or(out, shl({sh}, {val}))")
        else:
            body.append(f"out := or(out, {val})")

    comp_lines = "\n".join("            " + ln for ln in (mv_m + mv_inv + body))
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Experiment 24 (Idea 1b): Meet-in-the-middle round-hinted Rescue-Prime (comparison baseline).
library RescueMitm {{
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant RC = hex"{rc_mitm_hex()}";

    function loadRc() internal pure returns (uint256 rcPtr) {{
        bytes memory rc = RC;
        assembly ("memory-safe") {{
            rcPtr := add(rc, 32)
        }}
    }}

    function compressAt(uint256 left, uint256 right, uint256 hintOff, uint256 rcPtr)
        internal
        pure
        returns (uint256 out)
    {{
        assembly ("memory-safe") {{
{comp_lines}
        }}
    }}
}}
"""


def compute_zeros():
    zs, z = [], 0
    for _ in range(32):
        zs.append(z)
        z = pack8(R.compress(unpack8(z), unpack8(z)))
    return zs


def gen_trees_sol(zhex):
    def tree_contract(name, lib):
        return f"""
contract {name} {{
    uint256 internal constant DEPTH = 32;
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant ZEROS = hex"{zhex}";
    uint256[32] public filled;
    uint256[32] public roots;
    uint256 public size;

    constructor(uint256 start) {{
        size = start;
        if (start > 0) {{
            for (uint256 i = 0; i < DEPTH; i++) {{
                filled[i] = uint256(keccak256(abi.encode(i))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
                roots[i] = uint256(keccak256(abi.encode(i, 1))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
            }}
        }}
    }}

    function insert(uint256 leaf, bytes calldata hints) external returns (uint256 cur) {{
        if (hints.length != DEPTH * HINT_BYTES) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        uint256 rcPtr = {lib}.loadRc();
        bytes memory z = ZEROS;
        uint256 idx = size;
        size = idx + 1;
        cur = leaf;
        for (uint256 level = 0; level < DEPTH; level++) {{
            uint256 l;
            uint256 r;
            if (idx & 1 == 0) {{
                filled[level] = cur;
                l = cur;
                assembly ("memory-safe") {{
                    r := mload(add(z, add(32, shl(5, level))))
                }}
            }} else {{
                l = filled[level];
                r = cur;
            }}
            cur = {lib}.compressAt(l, r, hOff + (level << 9), rcPtr);
            idx >>= 1;
        }}
        roots[(idx + size) % 32] = cur;
    }}
}}
"""

    def bench_contract(name, lib):
        return f"""
contract {name} {{
    function compressHinted(uint256 left, uint256 right, bytes calldata hints) external pure returns (uint256) {{
        if (hints.length != 512) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        uint256 rcPtr = {lib}.loadRc();
        return {lib}.compressAt(left, right, hOff, rcPtr);
    }}

    function run(uint256 n, uint256 x, bytes calldata hints) external pure returns (uint256) {{
        if (hints.length != n * 512) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        uint256 rcPtr = {lib}.loadRc();
        for (uint256 i = 0; i < n; i++) {{
            x = {lib}.compressAt(x, x ^ i, hOff + (i << 9), rcPtr);
        }}
        return x;
    }}
}}
"""

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{RescueHinted}} from "./RescueHinted.sol";
import {{RescueHintedSwar}} from "./RescueHintedSwar.sol";
import {{RescueMitm}} from "./RescueMitm.sol";
{tree_contract("RescueHintedTree", "RescueHinted")}
{bench_contract("RescueHintedBench", "RescueHinted")}
{tree_contract("RescueSwarTree", "RescueHintedSwar")}
{bench_contract("RescueSwarBench", "RescueHintedSwar")}
{bench_contract("RescueMitmBench", "RescueMitm")}
"""


def gen_batch_sol(zhex):
    def pool_contract(name, lib, B):
        logb = B.bit_length() - 1
        n_comp = B + (B - 1) + (32 - logb)
        return f"""
contract {name} {{
    uint256 internal constant B = {B};
    uint256 internal constant LOG_B = {logb};
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = {H};
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant N_COMP = {n_comp};
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant ZEROS = hex"{zhex}";

    bytes32[B][H] public snap;
    uint256[DEPTH] public filled;
    uint256[32] public roots;
    uint64 public epoch;
    uint64 public count;
    uint64 public compacted;
    uint64 public rootIndex;

    event Deposit(uint256 indexed epoch, uint256 index, uint256 note, uint256 meta);

    constructor(uint256 start) {{
        if (start > 0) {{
            for (uint256 h = 0; h < H; h++) {{
                for (uint256 i = 0; i < B; i++) {{
                    snap[h][i] = keccak256(abi.encode(h, i));
                }}
            }}
            for (uint256 i = 0; i < DEPTH; i++) {{
                filled[i] = uint256(keccak256(abi.encode(i))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
                roots[i] = uint256(keccak256(abi.encode(i, 1))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
            }}
            epoch = uint64(start);
            compacted = uint64(start);
            rootIndex = 1;
        }}
    }}

    function _canonical(uint256 x) private pure {{
        assembly ("memory-safe") {{
            let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000
            let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            if and(or(x, add(x, MBIAS)), M80) {{ revert(0, 0) }}
        }}
    }}

    function deposit(uint256 note, uint256 meta) external {{
        _canonical(note);
        _canonical(meta);
        if (meta & ((1 << 192) - 1) != 0) revert();
        uint256 e = epoch;
        uint256 c = count;
        if (c == B) {{
            if (e + 1 >= compacted + H) revert();
            e += 1;
            c = 0;
        }}
        bytes32 prev = c == 0 ? bytes32(e) : snap[e % H][c - 1];
        snap[e % H][c] = keccak256(abi.encode(prev, note, meta));
        epoch = uint64(e);
        count = uint64(c + 1);
        emit Deposit(e, c, note, meta);
    }}

    function _h(uint256 l, uint256 r, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {{
        return {lib}.compressAt(l, r, hOff, rcPtr);
    }}

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {{
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        uint256 rcPtr = {lib}.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {{
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1] | 1, hOff, rcPtr);
            hOff += HINT_BYTES;
        }}
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {{
            for (uint256 j = 0; j < n / 2; j++) {{
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], hOff, rcPtr);
                hOff += HINT_BYTES;
            }}
        }}
        cur = lvl[0];
        uint256 idx = e;
        bytes memory z = ZEROS;
        for (uint256 level = LOG_B; level < DEPTH; level++) {{
            uint256 l;
            uint256 r;
            if (idx & 1 == 0) {{
                filled[level] = cur;
                l = cur;
                assembly ("memory-safe") {{
                    r := mload(add(z, add(32, shl(5, level))))
                }}
            }} else {{
                l = filled[level];
                r = cur;
            }}
            cur = _h(l, r, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }}
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }}

    function checkSnapshot(uint256 e, uint256[2][] calldata entries) external view returns (bool) {{
        uint256 k = entries.length;
        if (k == 0 || k > B || e > epoch || e + H <= epoch) revert();
        if (e == epoch && k > count) revert();
        bytes32 d = bytes32(e);
        for (uint256 i = 0; i < k; i++) {{
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
        }}
        return d == snap[e % H][k - 1];
    }}
}}
"""

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{RescueHinted}} from "./RescueHinted.sol";
import {{RescueHintedSwar}} from "./RescueHintedSwar.sol";
{pool_contract("RescueHintedPool32", "RescueHinted", 32)}
{pool_contract("RescueHintedPool64", "RescueHinted", 64)}
{pool_contract("RescueSwarPool32", "RescueHintedSwar", 32)}
{pool_contract("RescueSwarPool64", "RescueHintedSwar", 64)}
"""


def gen_test_sol(zs):
    """Generate comprehensive Foundry differential, boundary, and mutation tests."""
    tv = TEST_VECTORS[16]
    tv_out, tv_hints, _ = permute_with_hints(list(range(16)))
    assert tv_out == tv

    max_in = [P - 1] * 16
    max_out, max_hints, max_mitm = permute_with_hints(max_in)
    max_left = pack8([P - 1] * 8)
    max_right = pack8([P - 1] * 8)
    max_digest = pack8([(max_out[i] + P - 1) % P for i in range(8)])

    # Non-invertibility regression: (a', b') = permute^{-1}(D || R) must NOT compress to D
    rng_inv = random.Random(2401)
    inv_target_d = [rng_inv.randrange(P) for _ in range(8)]
    inv_target_r = [rng_inv.randrange(P) for _ in range(8)]
    inv_state = R.permute_inv(inv_target_d + inv_target_r)
    assert R.permute(inv_state) == inv_target_d + inv_target_r
    inv_a = pack8(inv_state[:8])
    inv_b = pack8(inv_state[8:])
    inv_d_word = pack8(inv_target_d)
    inv_ff_digest, inv_ff_hints, inv_ff_mitm = compress_with_hints(inv_a, inv_b)
    assert inv_ff_digest != inv_d_word, "feed-forward failed to break naive inverse"

    rng = random.Random(24)
    rand_cases = []
    for _ in range(5):
        l = pack8([rng.randrange(P) for _ in range(8)])
        r = pack8([rng.randrange(P) for _ in range(8)])
        d, h, hm = compress_with_hints(l, r)
        rand_cases.append((l, r, d, h, hm))

    B = 32
    entries = []
    for _ in range(B):
        note = pack8([rng.randrange(P) for _ in range(8)])
        meta = (rng.randrange(P) << 224) | (rng.randrange(P) << 192)
        entries.append((note, meta))
    batch_hints = bytearray()
    lvl = []
    for n, m in entries:
        d, h, _ = compress_with_hints(n, m | 1)
        lvl.append(d)
        batch_hints += h
    while len(lvl) > 1:
        nxt = []
        for j in range(len(lvl) // 2):
            d, h, _ = compress_with_hints(lvl[2 * j], lvl[2 * j + 1])
            nxt.append(d)
            batch_hints += h
        lvl = nxt
    cur = lvl[0]
    for level in range(5, 32):
        cur, h, _ = compress_with_hints(cur, zs[level])
        batch_hints += h
    batch_root = cur

    ins_leaf = pack8([rng.randrange(P) for _ in range(8)])
    ins_hints = bytearray()
    ins_cur = ins_leaf
    for level in range(32):
        ins_cur, h, _ = compress_with_hints(ins_cur, zs[level])
        ins_hints += h
    ins_root = ins_cur

    def hex_lit(b):
        return f'hex"{b.hex()}"'

    rand_checks = []
    for idx, (l, r, d, h, hm) in enumerate(rand_cases):
        rand_checks.append(f"""        {{
            bytes memory h = {hex_lit(h)};
            bytes memory hm = {hex_lit(hm)};
            require(hintedBench.compressHinted({l:#x}, {r:#x}, h) == {d:#x}, "hinted rand {idx}");
            require(swarBench.compressHinted({l:#x}, {r:#x}, h) == {d:#x}, "swar rand {idx}");
            require(mitmBench.compressHinted({l:#x}, {r:#x}, hm) == {d:#x}, "mitm rand {idx}");
        }}""")

    dep_lines = "\n".join(
        f"        poolH.deposit({n:#x}, {m:#x}); poolS.deposit({n:#x}, {m:#x}); e[{i}] = [uint256({n:#x}), {m:#x}];"
        for i, (n, m) in enumerate(entries)
    )

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{RescueHinted}} from "../src/RescueHinted.sol";
import {{RescueHintedSwar}} from "../src/RescueHintedSwar.sol";
import {{RescueHintedBench, RescueSwarBench, RescueMitmBench, RescueHintedTree, RescueSwarTree}} from "../src/RescueTrees.sol";
import {{RescueHintedPool32, RescueSwarPool32}} from "../src/RescueBatch.sol";

contract PermuteHarness {{
    function permuteHinted(uint256[16] memory st, bytes calldata hints) external pure returns (uint256[16] memory) {{
        if (hints.length != 512) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        RescueHinted.permuteAt(st, hOff, RescueHinted.loadRc());
        return st;
    }}

    function permuteSwar(uint256[16] memory st, bytes calldata hints) external pure returns (uint256[16] memory) {{
        if (hints.length != 512) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        RescueHintedSwar.permuteAt(st, hOff, RescueHintedSwar.loadRc());
        return st;
    }}
}}

contract RescueExp24Test {{
    uint256 internal constant P = 0x7f000001;

    PermuteHarness internal harness = new PermuteHarness();
    RescueHintedBench internal hintedBench = new RescueHintedBench();
    RescueSwarBench internal swarBench = new RescueSwarBench();
    RescueMitmBench internal mitmBench = new RescueMitmBench();

    function test_report_vector_both() public view {{
        uint256[16] memory st;
        for (uint256 i = 0; i < 16; i++) st[i] = i;
        bytes memory h = {hex_lit(tv_hints)};
        uint256[16] memory outH = harness.permuteHinted(st, h);
        uint256[16] memory outS = harness.permuteSwar(st, h);
        uint256[16] memory want = [uint256({tv[0]:#x}), {", ".join(f"{v:#x}" for v in tv[1:])}];
        for (uint256 i = 0; i < 16; i++) {{
            require(outH[i] == want[i], "hinted tv");
            require(outS[i] == want[i], "swar tv");
        }}
    }}

    function test_max_boundary_p_minus_1() public view {{
        uint256[16] memory st;
        for (uint256 i = 0; i < 16; i++) st[i] = P - 1;
        bytes memory h = {hex_lit(max_hints)};
        uint256[16] memory outH = harness.permuteHinted(st, h);
        uint256[16] memory outS = harness.permuteSwar(st, h);
        uint256[16] memory want = [uint256({max_out[0]:#x}), {", ".join(f"{v:#x}" for v in max_out[1:])}];
        for (uint256 i = 0; i < 16; i++) {{
            require(outH[i] == want[i], "hinted max");
            require(outS[i] == want[i], "swar max");
        }}
        require(hintedBench.compressHinted({max_left:#x}, {max_right:#x}, h) == {max_digest:#x}, "hinted max compress");
        require(swarBench.compressHinted({max_left:#x}, {max_right:#x}, h) == {max_digest:#x}, "swar max compress");
        require(mitmBench.compressHinted({max_left:#x}, {max_right:#x}, {hex_lit(max_mitm)}) == {max_digest:#x}, "mitm max compress");
    }}

    function test_random_compressions() public view {{
{chr(10).join(rand_checks)}
    }}

    function test_non_invertibility_regression() public view {{
        // (a', b') = permute^{{-1}}(D || R): without feed-forward this yielded D in O(1).
        // With truncated feed-forward Tr_8(pi(a' || b') + (a' || b')), compress(a', b') != D.
        uint256 aPrime = {inv_a:#x};
        uint256 bPrime = {inv_b:#x};
        uint256 targetD = {inv_d_word:#x};
        uint256 wantDigest = {inv_ff_digest:#x};
        bytes memory h = {hex_lit(inv_ff_hints)};
        bytes memory hm = {hex_lit(inv_ff_mitm)};

        uint256 gotH = hintedBench.compressHinted(aPrime, bPrime, h);
        uint256 gotS = swarBench.compressHinted(aPrime, bPrime, h);
        uint256 gotM = mitmBench.compressHinted(aPrime, bPrime, hm);

        require(gotH == wantDigest && gotH != targetD, "hinted non-invertibility");
        require(gotS == wantDigest && gotS != targetD, "swar non-invertibility");
        require(gotM == wantDigest && gotM != targetD, "mitm non-invertibility");
    }}

    function test_tree_insert_and_batch_compact() public {{
        RescueHintedTree tH = new RescueHintedTree(0);
        RescueSwarTree tS = new RescueSwarTree(0);
        bytes memory ih = {hex_lit(bytes(ins_hints))};
        require(tH.insert({ins_leaf:#x}, ih) == {ins_root:#x}, "hinted insert");
        require(tS.insert({ins_leaf:#x}, ih) == {ins_root:#x}, "swar insert");

        RescueHintedPool32 poolH = new RescueHintedPool32(0);
        RescueSwarPool32 poolS = new RescueSwarPool32(0);
        uint256[2][32] memory e;
{dep_lines}
        bytes memory bh = {hex_lit(bytes(batch_hints))};
        require(poolH.compact(e, bh) == {batch_root:#x}, "hinted compact");
        require(poolS.compact(e, bh) == {batch_root:#x}, "swar compact");
    }}

    function _expectRevert(address target, bytes memory callData, string memory msg_) internal view {{
        (bool ok,) = target.staticcall(callData);
        require(!ok, msg_);
    }}

    function test_mutations_hint_bitflips_both() public view {{
        uint256 l = {rand_cases[0][0]:#x};
        uint256 r = {rand_cases[0][1]:#x};
        bytes memory valid = {hex_lit(rand_cases[0][3])};
        // Flip every 4-byte hint element (all 128 elements: LSB flip + non-canonical y + P)
        for (uint256 elem = 0; elem < 128; elem++) {{
            bytes memory m1 = bytes.concat(valid);
            m1[elem * 4 + 3] = bytes1(uint8(m1[elem * 4 + 3]) ^ 0x01);
            bytes memory cd1 = abi.encodeCall(RescueHintedBench.compressHinted, (l, r, m1));
            _expectRevert(address(hintedBench), cd1, "hinted lsb flip accepted");
            _expectRevert(address(swarBench), cd1, "swar lsb flip accepted");

            bytes memory m2 = bytes.concat(valid);
            uint32 orig = (uint32(uint8(m2[elem * 4])) << 24)
                | (uint32(uint8(m2[elem * 4 + 1])) << 16)
                | (uint32(uint8(m2[elem * 4 + 2])) << 8)
                | uint32(uint8(m2[elem * 4 + 3]));
            uint32 nonCanon = orig + uint32(P);
            m2[elem * 4] = bytes1(uint8(nonCanon >> 24));
            m2[elem * 4 + 1] = bytes1(uint8(nonCanon >> 16));
            m2[elem * 4 + 2] = bytes1(uint8(nonCanon >> 8));
            m2[elem * 4 + 3] = bytes1(uint8(nonCanon));
            bytes memory cd2 = abi.encodeCall(RescueHintedBench.compressHinted, (l, r, m2));
            _expectRevert(address(hintedBench), cd2, "hinted y+P accepted");
            _expectRevert(address(swarBench), cd2, "swar y+P accepted");
        }}
    }}

    function test_mutations_edge_canonical_and_framing() public view {{
        uint256 l = {rand_cases[0][0]:#x};
        uint256 r = {rand_cases[0][1]:#x};
        bytes memory valid = {hex_lit(rand_cases[0][3])};

        uint32[4] memory badVals = [uint32(0x7f000001), uint32(0x7fffffff), uint32(0x80000000), uint32(0xffffffff)];
        for (uint256 k = 0; k < 4; k++) {{
            bytes memory m = bytes.concat(valid);
            uint32 v = badVals[k];
            m[0] = bytes1(uint8(v >> 24));
            m[1] = bytes1(uint8(v >> 16));
            m[2] = bytes1(uint8(v >> 8));
            m[3] = bytes1(uint8(v));
            bytes memory cd = abi.encodeCall(RescueHintedBench.compressHinted, (l, r, m));
            _expectRevert(address(hintedBench), cd, "hinted badVal accepted");
            _expectRevert(address(swarBench), cd, "swar badVal accepted");
        }}

        uint256 badLeft = (uint256(P) << 224) | (l & ((uint256(1) << 224) - 1));
        uint256 badRight = (r & ~uint256(0xffffffff)) | P;
        _expectRevert(address(hintedBench), abi.encodeCall(RescueHintedBench.compressHinted, (badLeft, r, valid)), "hinted badLeft");
        _expectRevert(address(swarBench), abi.encodeCall(RescueSwarBench.compressHinted, (badLeft, r, valid)), "swar badLeft");
        _expectRevert(address(hintedBench), abi.encodeCall(RescueHintedBench.compressHinted, (l, badRight, valid)), "hinted badRight");
        _expectRevert(address(swarBench), abi.encodeCall(RescueSwarBench.compressHinted, (l, badRight, valid)), "swar badRight");

        bytes memory trunc = new bytes(511);
        for (uint256 i = 0; i < 511; i++) trunc[i] = valid[i];
        bytes memory trail = bytes.concat(valid, hex"00");
        _expectRevert(address(hintedBench), abi.encodeCall(RescueHintedBench.compressHinted, (l, r, trunc)), "hinted trunc");
        _expectRevert(address(swarBench), abi.encodeCall(RescueSwarBench.compressHinted, (l, r, trunc)), "swar trunc");
        _expectRevert(address(hintedBench), abi.encodeCall(RescueHintedBench.compressHinted, (l, r, trail)), "hinted trail");
        _expectRevert(address(swarBench), abi.encodeCall(RescueSwarBench.compressHinted, (l, r, trail)), "swar trail");
    }}
}}
"""


def main():
    check_swar_bounds()
    cdir = os.path.join(ROOT, "contracts")
    os.makedirs(os.path.join(cdir, "src"), exist_ok=True)
    os.makedirs(os.path.join(cdir, "test"), exist_ok=True)
    zs = compute_zeros()
    zhex = "".join(f"{x:064x}" for x in zs)

    open(os.path.join(cdir, "src", "RescueHinted.sol"), "w").write(gen_rescue_hinted_sol())
    open(os.path.join(cdir, "src", "RescueHintedSwar.sol"), "w").write(gen_rescue_swar_sol())
    open(os.path.join(cdir, "src", "RescueMitm.sol"), "w").write(gen_rescue_mitm_sol())
    open(os.path.join(cdir, "src", "RescueTrees.sol"), "w").write(gen_trees_sol(zhex))
    open(os.path.join(cdir, "src", "RescueBatch.sol"), "w").write(gen_batch_sol(zhex))
    open(os.path.join(cdir, "test", "RescueExp24.t.sol"), "w").write(gen_test_sol(zs))
    print("Generated all Experiment 24 contracts and tests successfully.")


if __name__ == "__main__":
    main()
