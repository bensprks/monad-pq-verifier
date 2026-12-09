#!/usr/bin/env python3
"""Generate Solidity contracts and Foundry tests for Experiment 25:
Athena RESCUE(p, 24, 8) true capacity-8 sponge (`t = 24, r = 16, c = 8, alpha = 3, 8 rounds`)
with calldata-hinted inverse S-box verification and column-major 3-lane 85-bit SWAR MDS.
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "rescue"))
from rescue_ref import ALPHA, BETA, P, ROUNDS, TEST_VECTORS, Rescue, matvec  # noqa: E402

T = 24
HINT_BYTES = ROUNDS * T * 4  # 8 * 24 * 4 = 768 bytes
DOMAIN_LEAF = 1
DOMAIN_NODE = 2
H = 4  # L0 ring buffer history (matches Exp 23/24)

R24 = Rescue(T)


def pack8(xs):
    assert len(xs) == 8
    out = 0
    for x in xs:
        assert 0 <= x < P
        out = (out << 32) | x
    return out


def unpack8(w):
    return [(w >> (32 * (7 - i))) & 0xFFFFFFFF for i in range(8)]


def pack3_85(a, b, c):
    assert 0 <= a < P and 0 <= b < P and 0 <= c < P
    return a | (b << 85) | (c << 170)


def permute_with_hints(st):
    """Run RESCUE(p, 24, 8) permutation on 24-element state and return (out_state, hints_768B)."""
    x = list(st)
    assert len(x) == T and all(0 <= v < P for v in x)
    hints = bytearray()
    for r in range(ROUNDS):
        x = matvec(R24.m, [pow(v, ALPHA, P) for v in x])
        x = [(a + b) % P for a, b in zip(x, R24.rc[2 * r])]
        y = [pow(v, BETA, P) for v in x]
        for v in y:
            hints += v.to_bytes(4, "big")
        x = matvec(R24.m, y)
        x = [(a + b) % P for a, b in zip(x, R24.rc[2 * r + 1])]
    return x, bytes(hints)


def permute_inv(st):
    """Exact inverse of RESCUE(p, 24, 8) permutation."""
    x = list(st)
    assert len(x) == T and all(0 <= v < P for v in x)
    for r in range(ROUNDS - 1, -1, -1):
        x = [(a - b) % P for a, b in zip(x, R24.rc[2 * r + 1])]
        x = matvec(R24.m_inv, x)
        x = [pow(v, ALPHA, P) for v in x]
        x = [(a - b) % P for a, b in zip(x, R24.rc[2 * r])]
        x = matvec(R24.m_inv, x)
        x = [pow(v, BETA, P) for v in x]
    return x


def compress24(left, right, domain_tag=DOMAIN_NODE):
    """True capacity-8 sponge 2-to-1 compression:
    permute_24(unpack8(left) || unpack8(right) || [domain_tag, 0, 0, 0, 0, 0, 0, 0])[0..8].
    """
    assert 0 <= domain_tag < P
    st = unpack8(left) + unpack8(right) + [domain_tag, 0, 0, 0, 0, 0, 0, 0]
    out, hints = permute_with_hints(st)
    return pack8(out[:8]), hints


def compute_zeros():
    zs, z = [], 0
    for _ in range(32):
        zs.append(z)
        z, _ = compress24(z, z, DOMAIN_NODE)
    return zs


def rc_swar_hex():
    """Pack round constants into 8 256-bit words per step (24 / 3 = 8 SWAR accumulators).
    16 steps * 8 words * 32 bytes = 4096 bytes.
    """
    raw = bytearray()
    for step in range(2 * ROUNDS):
        rc = R24.rc[step]
        for g in range(8):
            w = pack3_85(rc[3 * g], rc[3 * g + 1], rc[3 * g + 2])
            raw += w.to_bytes(32, "big")
    assert len(raw) == 4096
    return raw.hex()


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
        "    let a6 := mload(add(rcStepPtr, 192))",
        "    let a7 := mload(add(rcStepPtr, 224))",
    ]
    for b in range(T):
        ks = [pack3_85(R24.m[3 * g][b], R24.m[3 * g + 1][b], R24.m[3 * g + 2][b]) for g in range(8)]
        load_expr = "mload(s)" if b == 0 else f"mload(add(s, {32 * b}))"
        lines += [
            f"    {{ let v := {load_expr}",
            "      v := mulmod(mulmod(v, v, 0x7f000001), v, 0x7f000001)",
        ]
        for g in range(8):
            lines.append(f"      a{g} := add(a{g}, mul(v, {ks[g]:#x}))")
        lines[-1] += " }"
    for g in range(8):
        ag = f"a{g}"
        lines += [
            f"    mstore(add(s, {32 * (3 * g)}), mod(and({ag}, 0x1fffffffffffffffffffff), 0x7f000001))",
            f"    mstore(add(s, {32 * (3 * g + 1)}), mod(and(shr(85, {ag}), 0x1fffffffffffffffffffff), 0x7f000001))",
            f"    mstore(add(s, {32 * (3 * g + 2)}), mod(shr(170, {ag}), 0x7f000001))",
        ]
    lines.append("}")
    return lines


def swar_matvec_hint_rc_fn(fn_name="matvecHintRc", eight_only=False):
    """Fused in-place Step 2: reads 24 uint32 hints (3 calldata words = 96 B), SWAR-checks < P,
    verifies y^3 == s[b], and accumulates 3-lane 85-bit SWAR MDS directly.
    Uses scratch slot 0x00 for bad accumulator when full 24-row output is computed so stack depth
    stays well within legacy Yul's 16-slot limit.
    """
    if not eight_only:
        lines = [
            f"function {fn_name}(s, hPtr, rcStepPtr) -> bad {{",
            "    let a0 := mload(rcStepPtr)",
            "    let a1 := mload(add(rcStepPtr, 32))",
            "    let a2 := mload(add(rcStepPtr, 64))",
            "    let a3 := mload(add(rcStepPtr, 96))",
            "    let a4 := mload(add(rcStepPtr, 128))",
            "    let a5 := mload(add(rcStepPtr, 160))",
            "    let a6 := mload(add(rcStepPtr, 192))",
            "    let a7 := mload(add(rcStepPtr, 224))",
            "    mstore(0x00, 0)",
        ]
        for chunk in range(3):
            cd_expr = "calldataload(hPtr)" if chunk == 0 else f"calldataload(add(hPtr, {32 * chunk}))"
            lines += [
                "    {",
                f"        let w := {cd_expr}",
                "        mstore(0x00, or(mload(0x00), and(or(w, add(w, 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff)), 0x8000000080000000800000008000000080000000800000008000000080000000)))",
            ]
            for j in range(8):
                b = chunk * 8 + j
                ks = [pack3_85(R24.m[3 * g][b], R24.m[3 * g + 1][b], R24.m[3 * g + 2][b]) for g in range(8)]
                sh = 32 * (7 - j)
                y_expr = f"shr({sh}, w)" if sh > 0 else "w"
                if j > 0:
                    y_expr = f"and({y_expr}, 0xffffffff)"
                st_expr = "mload(s)" if b == 0 else f"mload(add(s, {32 * b}))"
                lines += [
                    f"        {{ let y := {y_expr}",
                    f"          mstore(0x00, or(mload(0x00), xor(mulmod(mulmod(y, y, 0x7f000001), y, 0x7f000001), {st_expr})))",
                ]
                for g in range(8):
                    lines.append(f"          a{g} := add(a{g}, mul(y, {ks[g]:#x}))")
                lines[-1] += " }"
            lines.append("    }")
        for g in range(8):
            ag = f"a{g}"
            lines += [
                f"    mstore(add(s, {32 * (3 * g)}), mod(and({ag}, 0x1fffffffffffffffffffff), 0x7f000001))",
                f"    mstore(add(s, {32 * (3 * g + 1)}), mod(and(shr(85, {ag}), 0x1fffffffffffffffffffff), 0x7f000001))",
                f"    mstore(add(s, {32 * (3 * g + 2)}), mod(shr(170, {ag}), 0x7f000001))",
            ]
        lines += [
            "    bad := mload(0x00)",
            "}",
        ]
        return lines
    else:
        lines = [
            f"function {fn_name}(s, hPtr, rcStepPtr) -> res, bad {{",
            "    let a0 := mload(rcStepPtr)",
            "    let a1 := mload(add(rcStepPtr, 32))",
            "    let a2 := mload(add(rcStepPtr, 64))",
        ]
        for chunk in range(3):
            cd_expr = "calldataload(hPtr)" if chunk == 0 else f"calldataload(add(hPtr, {32 * chunk}))"
            bad_upd = (
                "bad := and(or(w, add(w, 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff)), 0x8000000080000000800000008000000080000000800000008000000080000000)"
                if chunk == 0
                else "bad := or(bad, and(or(w, add(w, 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff)), 0x8000000080000000800000008000000080000000800000008000000080000000))"
            )
            lines += [
                "    {",
                f"        let w := {cd_expr}",
                f"        {bad_upd}",
            ]
            for j in range(8):
                b = chunk * 8 + j
                k0 = pack3_85(R24.m[0][b], R24.m[1][b], R24.m[2][b])
                k1 = pack3_85(R24.m[3][b], R24.m[4][b], R24.m[5][b])
                k2 = pack3_85(R24.m[6][b], R24.m[7][b], 0)
                sh = 32 * (7 - j)
                y_expr = f"shr({sh}, w)" if sh > 0 else "w"
                if j > 0:
                    y_expr = f"and({y_expr}, 0xffffffff)"
                st_expr = "mload(s)" if b == 0 else f"mload(add(s, {32 * b}))"
                lines += [
                    f"        {{ let y := {y_expr}",
                    f"          bad := or(bad, xor(mulmod(mulmod(y, y, 0x7f000001), y, 0x7f000001), {st_expr}))",
                    f"          a0 := add(a0, mul(y, {k0:#x}))",
                    f"          a1 := add(a1, mul(y, {k1:#x}))",
                    f"          a2 := add(a2, mul(y, {k2:#x})) }}",
                ]
            lines.append("    }")
        lines += [
            "    let p := 0x7f000001",
            "    let m85 := 0x1fffffffffffffffffffff",
            "    res := shl(224, mod(and(a0, m85), p))",
            "    res := or(res, shl(192, mod(and(shr(85, a0), m85), p)))",
            "    res := or(res, shl(160, mod(shr(170, a0), p)))",
            "    res := or(res, shl(128, mod(and(a1, m85), p)))",
            "    res := or(res, shl(96, mod(and(shr(85, a1), m85), p)))",
            "    res := or(res, shl(64, mod(shr(170, a1), p)))",
            "    res := or(res, shl(32, mod(and(a2, m85), p)))",
            "    res := or(res, mod(and(shr(85, a2), m85), p))",
            "}",
        ]
        return lines


def gen_rescue24_swar_sol():
    mv_cube = swar_matvec_cube_rc_fn("matvecCubeRc")
    mv_hint = swar_matvec_hint_rc_fn("matvecHintRc", eight_only=False)
    mv_hint8 = swar_matvec_hint_rc_fn("matvecHint8Rc", eight_only=True)

    def make_body(compress_only):
        body = ["let bad := 0"]
        if compress_only:
            body += [
                "let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000",
                "let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff",
                "bad := or(or(and(or(left, add(left, MBIAS)), M80), and(or(right, add(right, MBIAS)), M80)), iszero(lt(domainTag, 0x7f000001)))",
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
            # Fixed capacity IV: [domainTag, 0, 0, 0, 0, 0, 0, 0]
            body.append("mstore(add(st, 512), domainTag)")
            for i in range(17, 24):
                body.append(f"mstore(add(st, {32 * i}), 0)")
        rounds_loop = 7 if compress_only else 8
        body.append(f"for {{ let r := 0 }} lt(r, {rounds_loop}) {{ r := add(r, 1) }} {{")
        body.append("    let rcBase := add(rcPtr, shl(9, r))")
        body.append("    matvecCubeRc(st, rcBase)")
        body.append("    bad := or(bad, matvecHintRc(st, add(hintOff, mul(r, 96)), add(rcBase, 256)))")
        body.append("}")
        if compress_only:
            body.append("matvecCubeRc(st, add(rcPtr, 3584))")
            body.append("let b7 := 0")
            body.append("out, b7 := matvecHint8Rc(st, add(hintOff, 672), add(rcPtr, 3840))")
            body.append("bad := or(bad, b7)")
        body.append("if bad { revert(0, 0) }")
        return body

    perm_lines = "\n".join("            " + ln for ln in (mv_cube + mv_hint + make_body(False)))
    comp_lines = "\n".join("            " + ln for ln in (mv_cube + mv_hint + mv_hint8 + make_body(True)))

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Experiment 25: Athena Consortium unmodified RESCUE(p, 24, 8) true capacity-8 sponge
/// (t = 24, r = 16, c = 8, alpha = 3, 8 rounds, KoalaBear P = 0x7f000001) with calldata-hinted
/// inverse S-box verification (`y < P` SWAR canonical check + `y^3 == state mod P`) and
/// column-major 3-lane 85-bit SWAR MDS matrix-vector multiplication.
///
/// Overflow proof: every state/matrix element is <= P - 1 = 0x7f000000 < 2^31.
/// Each 24-term dot product plus round constant is <= 24 * (P - 1)^2 + (P - 1) < 2^66.6 < 2^85,
/// leaving 18.4+ bits of headroom per 85-bit slot (zero cross-lane carry).
///
/// True sponge 2-to-1 compression (no feed-forward):
///   compress24(left, right, domainTag) =
///       permute_24(unpack8(left) || unpack8(right) || [domainTag, 0, 0, 0, 0, 0, 0, 0])[0..8]
library Rescue24HintedSwar {{
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant HINT_BYTES = {HINT_BYTES};
    uint256 internal constant DOMAIN_LEAF = {DOMAIN_LEAF};
    uint256 internal constant DOMAIN_NODE = {DOMAIN_NODE};
    bytes internal constant RC = hex"{rc_swar_hex()}";

    function loadRc() internal pure returns (uint256 rcPtr) {{
        bytes memory rc = RC;
        assembly ("memory-safe") {{
            rcPtr := add(rc, 32)
        }}
    }}

    function permuteAt(uint256[24] memory st, uint256 hintOff, uint256 rcPtr) internal pure {{
        assembly ("memory-safe") {{
{perm_lines}
        }}
    }}

    function compressAt(uint256 left, uint256 right, uint256 domainTag, uint256 hintOff, uint256 rcPtr)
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


def gen_trees_sol(zhex):
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{Rescue24HintedSwar}} from "./Rescue24HintedSwar.sol";

contract Rescue24SwarTree {{
    uint256 internal constant DEPTH = 32;
    uint256 internal constant HINT_BYTES = {HINT_BYTES};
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
        uint256 rcPtr = Rescue24HintedSwar.loadRc();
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
            cur = Rescue24HintedSwar.compressAt(l, r, Rescue24HintedSwar.DOMAIN_NODE, hOff + level * HINT_BYTES, rcPtr);
            idx >>= 1;
        }}
        roots[(idx + size) % 32] = cur;
    }}
}}

contract Rescue24SwarBench {{
    uint256 internal constant HINT_BYTES = {HINT_BYTES};

    function compressHinted(uint256 left, uint256 right, uint256 domainTag, bytes calldata hints)
        external
        pure
        returns (uint256)
    {{
        if (hints.length != HINT_BYTES) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        uint256 rcPtr = Rescue24HintedSwar.loadRc();
        return Rescue24HintedSwar.compressAt(left, right, domainTag, hOff, rcPtr);
    }}

    function run(uint256 n, uint256 x, bytes calldata hints) external pure returns (uint256) {{
        if (hints.length != n * HINT_BYTES) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        uint256 rcPtr = Rescue24HintedSwar.loadRc();
        for (uint256 i = 0; i < n; i++) {{
            x = Rescue24HintedSwar.compressAt(x, x ^ i, Rescue24HintedSwar.DOMAIN_NODE, hOff + i * HINT_BYTES, rcPtr);
        }}
        return x;
    }}
}}
"""


def gen_batch_sol(zhex):
    def pool_contract(name, B):
        logb = B.bit_length() - 1
        n_comp = B + (B - 1) + (32 - logb)
        return f"""
contract {name} {{
    uint256 internal constant B = {B};
    uint256 internal constant LOG_B = {logb};
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = {H};
    uint256 internal constant N_COMP = {n_comp};
    uint256 internal constant HINT_BYTES = {HINT_BYTES};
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

    function _h(uint256 l, uint256 r, uint256 domainTag, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {{
        return Rescue24HintedSwar.compressAt(l, r, domainTag, hOff, rcPtr);
    }}

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {{
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        uint256 rcPtr = Rescue24HintedSwar.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {{
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1], Rescue24HintedSwar.DOMAIN_LEAF, hOff, rcPtr);
            hOff += HINT_BYTES;
        }}
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {{
            for (uint256 j = 0; j < n / 2; j++) {{
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], Rescue24HintedSwar.DOMAIN_NODE, hOff, rcPtr);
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
            cur = _h(l, r, Rescue24HintedSwar.DOMAIN_NODE, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }}
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }}
}}
"""

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{Rescue24HintedSwar}} from "./Rescue24HintedSwar.sol";
{pool_contract("Rescue24SwarPool32", 32)}
{pool_contract("Rescue24SwarPool64", 64)}
"""


def gen_test_sol(zs):
    rng = random.Random(25)

    # 1. Athena t = 24 test vector verbatim
    tv_in = list(range(T))
    tv_out, tv_h = permute_with_hints(tv_in)
    assert tv_out == TEST_VECTORS[24], "Athena t=24 test vector mismatch"

    # 2. P - 1 max boundary overflow test
    max_in = [P - 1] * T
    max_out, max_h = permute_with_hints(max_in)
    max_pack = pack8([P - 1] * 8)
    max_comp_out, max_comp_h = compress24(max_pack, max_pack, P - 1)

    # 3. Random compressions (leaf & node domain tags)
    rand_cases = []
    for idx in range(5):
        l = pack8([rng.randrange(P) for _ in range(8)])
        r = pack8([rng.randrange(P) for _ in range(8)])
        dom = DOMAIN_LEAF if idx % 2 == 0 else DOMAIN_NODE
        d, h = compress24(l, r, dom)
        rand_cases.append((l, r, dom, d, h))

    # 4. Non-invertibility regression test:
    # Choose target digest D (8 elements) and arbitrary 16-element tail R, invert permute_24:
    # (a', b', c') = permute_24^{-1}(D || R). Verify c' != IV_8 and compress24(a', b', DOMAIN_NODE) != D.
    target_d_elems = [rng.randrange(P) for _ in range(8)]
    target_r_elems = [rng.randrange(P) for _ in range(16)]
    inv_st = permute_inv(target_d_elems + target_r_elems)
    iv_node = [DOMAIN_NODE, 0, 0, 0, 0, 0, 0, 0]
    assert inv_st[16:] != iv_node, "inverted capacity unexpectedly matched IV_8"
    a_prime = pack8(inv_st[:8])
    b_prime = pack8(inv_st[8:16])
    target_d = pack8(target_d_elems)
    actual_d, inv_h = compress24(a_prime, b_prime, DOMAIN_NODE)
    assert actual_d != target_d, "sponge unexpectedly inverted to target D"
    # Also verify domain separation: same (a', b') with DOMAIN_LEAF gives different digest
    leaf_d, leaf_h = compress24(a_prime, b_prime, DOMAIN_LEAF)
    assert leaf_d != actual_d, "domain separation failed"

    # 5. Depth-32 insert + B=32 compaction root match
    entries_32 = []
    leaves_32 = []
    leaf_hints_32 = bytearray()
    for _ in range(32):
        note = pack8([rng.randrange(P) for _ in range(8)])
        meta = (rng.randrange(P) << 224) | (rng.randrange(P) << 192)
        entries_32.append((note, meta))
        lf, h = compress24(note, meta, DOMAIN_LEAF)
        leaves_32.append(lf)
        leaf_hints_32 += h

    # Single-insert tree root for those 32 leaves
    filled_tree = [0] * 32
    tree_hints_first = bytearray()
    tree_root = 0
    for idx, lf in enumerate(leaves_32):
        cur = lf
        k = idx
        h_this = bytearray()
        for lvl in range(32):
            if k & 1 == 0:
                filled_tree[lvl] = cur
                l, r = cur, zs[lvl]
            else:
                l, r = filled_tree[lvl], cur
            cur, h = compress24(l, r, DOMAIN_NODE)
            h_this += h
            k >>= 1
        if idx == 0:
            tree_hints_first = h_this
        tree_root = cur

    # Batched compaction hints for B = 32
    batch_hints = bytearray(leaf_hints_32)
    lvl_arr = list(leaves_32)
    while len(lvl_arr) > 1:
        nxt = []
        for j in range(len(lvl_arr) // 2):
            d, h = compress24(lvl_arr[2 * j], lvl_arr[2 * j + 1], DOMAIN_NODE)
            nxt.append(d)
            batch_hints += h
        lvl_arr = nxt
    cur = lvl_arr[0]
    for level in range(5, 32):
        cur, h = compress24(cur, zs[level], DOMAIN_NODE)
        batch_hints += h
    assert cur == tree_root, "batch root != single-insert tree root"

    # Also compute single-insert root after just leaf 0 for quick tree insert test
    cur0 = leaves_32[0]
    for level in range(32):
        cur0, _ = compress24(cur0, zs[level], DOMAIN_NODE)

    def fmt_arr24(xs):
        return "[" + ", ".join([f"uint256({xs[0]:#x})"] + [f"{x:#x}" for x in xs[1:]]) + "]"

    rand_blocks = []
    for i, (l, r, dom, d, h) in enumerate(rand_cases):
        rand_blocks.append(f"""        {{
            bytes memory h = hex"{h.hex()}";
            require(swarBench.compressHinted({l:#x}, {r:#x}, {dom}, h) == {d:#x}, "swar rand {i}");
        }}""")

    dep_lines = []
    for i, (n, m) in enumerate(entries_32):
        dep_lines.append(f"        pool.deposit({n:#x}, {m:#x});")
        dep_lines.append(f"        entries[{i}] = [uint256({n:#x}), uint256({m:#x})];")

    mut_l, mut_r, mut_dom, mut_d, mut_h = rand_cases[0]

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{Rescue24HintedSwar}} from "../src/Rescue24HintedSwar.sol";
import {{Rescue24SwarBench, Rescue24SwarTree}} from "../src/Rescue24Trees.sol";
import {{Rescue24SwarPool32}} from "../src/Rescue24Batch.sol";

contract Permute24Harness {{
    function permuteSwar(uint256[24] memory st, bytes calldata hints) external pure returns (uint256[24] memory) {{
        if (hints.length != {HINT_BYTES}) revert();
        uint256 hOff;
        assembly {{ hOff := hints.offset }}
        Rescue24HintedSwar.permuteAt(st, hOff, Rescue24HintedSwar.loadRc());
        return st;
    }}
}}

contract Rescue24Exp25Test {{
    uint256 internal constant P = 0x7f000001;

    Permute24Harness internal harness = new Permute24Harness();
    Rescue24SwarBench internal swarBench = new Rescue24SwarBench();

    function test_athena_t24_vector() public view {{
        uint256[24] memory st;
        for (uint256 i = 0; i < 24; i++) st[i] = i;
        bytes memory h = hex"{tv_h.hex()}";
        uint256[24] memory outS = harness.permuteSwar(st, h);
        uint256[24] memory want = {fmt_arr24(tv_out)};
        for (uint256 i = 0; i < 24; i++) {{
            require(outS[i] == want[i], "athena t=24 tv");
        }}
    }}

    function test_max_boundary_p_minus_1() public view {{
        uint256[24] memory st;
        for (uint256 i = 0; i < 24; i++) st[i] = P - 1;
        bytes memory h = hex"{max_h.hex()}";
        uint256[24] memory outS = harness.permuteSwar(st, h);
        uint256[24] memory want = {fmt_arr24(max_out)};
        for (uint256 i = 0; i < 24; i++) {{
            require(outS[i] == want[i], "swar max perm");
        }}
        bytes memory hc = hex"{max_comp_h.hex()}";
        require(
            swarBench.compressHinted({max_pack:#x}, {max_pack:#x}, P - 1, hc) == {max_comp_out:#x},
            "swar max compress"
        );
    }}

    function test_random_compressions() public view {{
{chr(10).join(rand_blocks)}
    }}

    function test_non_invertibility_and_domain_separation() public view {{
        // (a', b', c') = permute_24^{{-1}}(D || R):
        // c' != IV_8 = [DOMAIN_NODE, 0..0], so true capacity-8 sponge compression of (a', b') != D.
        uint256 aPrime = {a_prime:#x};
        uint256 bPrime = {b_prime:#x};
        uint256 targetD = {target_d:#x};
        uint256 wantNode = {actual_d:#x};
        uint256 wantLeaf = {leaf_d:#x};
        bytes memory hNode = hex"{inv_h.hex()}";
        bytes memory hLeaf = hex"{leaf_h.hex()}";

        uint256 gotNode = swarBench.compressHinted(aPrime, bPrime, Rescue24HintedSwar.DOMAIN_NODE, hNode);
        uint256 gotLeaf = swarBench.compressHinted(aPrime, bPrime, Rescue24HintedSwar.DOMAIN_LEAF, hLeaf);
        require(gotNode == wantNode && gotNode != targetD, "sponge non-invertibility");
        require(gotLeaf == wantLeaf && gotLeaf != gotNode, "domain separation");
    }}

    function test_tree_insert_and_batch_compact() public {{
        Rescue24SwarTree tree = new Rescue24SwarTree(0);
        uint256 r0 = tree.insert({leaves_32[0]:#x}, hex"{tree_hints_first.hex()}");
        require(r0 == {cur0:#x}, "single insert root");

        Rescue24SwarPool32 pool = new Rescue24SwarPool32(0);
        uint256[2][32] memory entries;
{chr(10).join(dep_lines)}
        uint256 batchRoot = pool.compact(entries, hex"{batch_hints.hex()}");
        require(batchRoot == {tree_root:#x}, "batch root == tree root");
    }}

    function test_structured_mutations_revert() public view {{
        uint256 l = {mut_l:#x};
        uint256 r = {mut_r:#x};
        uint256 dom = {mut_dom};
        bytes memory goodH = hex"{mut_h.hex()}";
        require(swarBench.compressHinted(l, r, dom, goodH) == {mut_d:#x}, "baseline");

        // 1. Hint LSB flips across rounds and positions (16 distinct byte offsets)
        for (uint256 k = 0; k < 16; k++) {{
            bytes memory badH = new bytes(goodH.length);
            for (uint256 i = 0; i < goodH.length; i++) badH[i] = goodH[i];
            uint256 pos = (k * 47 + 3) % goodH.length;
            badH[pos] ^= 0x01;
            (bool ok,) = address(swarBench).staticcall(
                abi.encodeWithSelector(swarBench.compressHinted.selector, l, r, dom, badH)
            );
            require(!ok, "hint LSB flip accepted");
        }}

        // 2. Non-canonical y + P shifts across hint lanes
        for (uint256 k = 0; k < 8; k++) {{
            bytes memory badH = new bytes(goodH.length);
            for (uint256 i = 0; i < goodH.length; i++) badH[i] = goodH[i];
            uint256 off = (k * 96) + (k % 8) * 4;
            uint32 v = (uint32(uint8(badH[off])) << 24)
                | (uint32(uint8(badH[off + 1])) << 16)
                | (uint32(uint8(badH[off + 2])) << 8)
                | uint32(uint8(badH[off + 3]));
            uint32 vp = v + uint32(P);
            badH[off] = bytes1(uint8(vp >> 24));
            badH[off + 1] = bytes1(uint8(vp >> 16));
            badH[off + 2] = bytes1(uint8(vp >> 8));
            badH[off + 3] = bytes1(uint8(vp));
            (bool ok,) = address(swarBench).staticcall(
                abi.encodeWithSelector(swarBench.compressHinted.selector, l, r, dom, badH)
            );
            require(!ok, "hint y+P accepted");
        }}

        // 3. Edge values P and 0xffffffff in hint and input lanes, plus invalid domainTag = P
        uint32[2] memory edges = [uint32(P), uint32(0xffffffff)];
        for (uint256 e = 0; e < 2; e++) {{
            bytes memory badH = new bytes(goodH.length);
            for (uint256 i = 0; i < goodH.length; i++) badH[i] = goodH[i];
            badH[0] = bytes1(uint8(edges[e] >> 24));
            badH[1] = bytes1(uint8(edges[e] >> 16));
            badH[2] = bytes1(uint8(edges[e] >> 8));
            badH[3] = bytes1(uint8(edges[e]));
            (bool ok,) = address(swarBench).staticcall(
                abi.encodeWithSelector(swarBench.compressHinted.selector, l, r, dom, badH)
            );
            require(!ok, "hint edge accepted");

            uint256 badL = (l & ~(uint256(0xffffffff) << 224)) | (uint256(edges[e]) << 224);
            (ok,) = address(swarBench).staticcall(
                abi.encodeWithSelector(swarBench.compressHinted.selector, badL, r, dom, goodH)
            );
            require(!ok, "input edge accepted");
        }}
        {{
            (bool ok,) = address(swarBench).staticcall(
                abi.encodeWithSelector(swarBench.compressHinted.selector, l, r, P, goodH)
            );
            require(!ok, "domainTag=P accepted");
        }}

        // 4. Truncated and trailing hint lengths
        {{
            bytes memory shortH = new bytes({HINT_BYTES - 1});
            for (uint256 i = 0; i < shortH.length; i++) shortH[i] = goodH[i];
            (bool ok,) = address(swarBench).staticcall(
                abi.encodeWithSelector(swarBench.compressHinted.selector, l, r, dom, shortH)
            );
            require(!ok, "truncated hints accepted");

            bytes memory longH = new bytes({HINT_BYTES + 1});
            for (uint256 i = 0; i < goodH.length; i++) longH[i] = goodH[i];
            (ok,) = address(swarBench).staticcall(
                abi.encodeWithSelector(swarBench.compressHinted.selector, l, r, dom, longH)
            );
            require(!ok, "trailing hints accepted");
        }}
    }}
}}
"""


def main():
    zs = compute_zeros()
    zhex = b"".join(z.to_bytes(32, "big") for z in zs).hex()

    src_dir = os.path.join(ROOT, "contracts", "src")
    test_dir = os.path.join(ROOT, "contracts", "test")
    os.makedirs(src_dir, exist_ok=True)
    os.makedirs(test_dir, exist_ok=True)

    with open(os.path.join(src_dir, "Rescue24HintedSwar.sol"), "w") as f:
        f.write(gen_rescue24_swar_sol())
    with open(os.path.join(src_dir, "Rescue24Trees.sol"), "w") as f:
        f.write(gen_trees_sol(zhex))
    with open(os.path.join(src_dir, "Rescue24Batch.sol"), "w") as f:
        f.write(gen_batch_sol(zhex))
    with open(os.path.join(test_dir, "Rescue24Exp25.t.sol"), "w") as f:
        f.write(gen_test_sol(zs))

    print("Generated Experiment 25 contracts and tests successfully.")


if __name__ == "__main__":
    main()
