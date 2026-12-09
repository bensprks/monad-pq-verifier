#!/usr/bin/env python3
"""Generate Solidity for Poseidon2-KoalaBear-16 (Plonky3 constants) and two append-only Merkle
trees for Experiment 20's deposit-cost measurement.

    python3 -I gen_p2sol.py p2vectors.json out_dir

Writes `src/Poseidon2KB16.sol`, `src/Trees.sol` and `test/P2.t.sol` (vector checks). The
permutation is straight-line Yul over a memory state (each round loads, transforms and stores its
16 lanes) and reduces lazily (KoalaBear p < 2^31). A 16-stack-variable form (`perm_body`) is kept
for reference: solc exhausts 24 GB compiling it under via-IR. Compiled with the legacy pipeline.
"""

import json
import os
import re
import sys

P = 0x7F000001
M4 = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]


def check_layers(d):
    ext = d["external_matrix"]
    for i in range(16):
        for j in range(16):
            want = M4[i % 4][j % 4] * (2 if i // 4 == j // 4 else 1)
            assert ext[i][j] == want % P, ("external", i, j)
    inn = d["internal_matrix"]
    diag = []
    for i in range(16):
        for j in range(16):
            if i != j:
                assert inn[i][j] == 1, ("internal", i, j)
        diag.append((inn[i][i] - 1) % P)
    return diag


def ext_layer(v):
    """Code for the external layer on variables v[0..15] (unreduced inputs < 2^40)."""
    lines = ["{"]
    for k in range(4):
        a, b, c, e = v[4 * k: 4 * k + 4]
        lines.append("{")
        # Plonky3's apply_mat4: M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
        lines.append(f"let t01 := add({a}, {b})")
        lines.append(f"let t23 := add({c}, {e})")
        lines.append("let t0123 := add(t01, t23)")
        lines.append(f"let t01123 := add(t0123, {b})")
        lines.append(f"let t01233 := add(t0123, {e})")
        lines.append(f"{e} := add(t01233, add({a}, {a}))")
        lines.append(f"{b} := add(t01123, add({c}, {c}))")
        lines.append(f"{a} := add(t01123, t01)")
        lines.append(f"{c} := add(t01233, t23)")
        lines.append("}")
    for j in range(4):
        lines.append(f"let u{j} := add(add({v[j]}, {v[4 + j]}), add({v[8 + j]}, {v[12 + j]}))")
    for i in range(16):
        lines.append(f"{v[i]} := mod(add({v[i]}, u{i % 4}), P)")
    lines.append("}")
    return lines


def m4_check():
    # The t-formulas above must equal M4 (Plonky3's apply_mat4).
    import random
    for _ in range(100):
        x = [random.randrange(P) for _ in range(4)]
        a, b, c, e = x
        t01, t23 = a + b, c + e
        t0123 = t01 + t23
        t01123, t01233 = t0123 + b, t0123 + e
        got = [t01123 + t01, t01123 + 2 * c, t01233 + t23, t01233 + 2 * a]
        want = [sum(M4[i][j] * x[j] for j in range(4)) for i in range(4)]
        assert [g % P for g in got] == [w % P for w in want], (got, want)


def perm_body(d, diag):
    v = [f"s{i}" for i in range(16)]
    out = [f"let {x} := mload(add(st, {32 * i}))" for i, x in enumerate(v)]
    out += ext_layer(v)
    for r in range(4):
        rc = d["rc_external_initial"][r]
        for i in range(16):
            out.append(f"{{ let x := add({v[i]}, {rc[i]}) {v[i]} := mulmod(mulmod(x, x, P), x, P) }}")
        out += ext_layer(v)
    for r in range(20):
        out.append(f"{{ let x := add(s0, {d['rc_internal'][r]}) s0 := mulmod(mulmod(x, x, P), x, P) }}")
        out.append("{ let sum := add(add(add(add(s0, s1), add(s2, s3)), add(add(s4, s5), add(s6, s7))), "
                   "add(add(add(s8, s9), add(s10, s11)), add(add(s12, s13), add(s14, s15))))")
        for i in range(16):
            out.append(f"  {v[i]} := mod(add(sum, mul({v[i]}, {diag[i]})), P)")
        out.append("}")
    for r in range(4):
        rc = d["rc_external_final"][r]
        for i in range(16):
            out.append(f"{{ let x := add({v[i]}, {rc[i]}) {v[i]} := mulmod(mulmod(x, x, P), x, P) }}")
        out += ext_layer(v)
    out += [f"mstore(add(st, {32 * i}), {x})" for i, x in enumerate(v)]
    return out


def perm_body_mem(d, diag):
    """State stays in `st` (memory); each round loads, transforms and stores its lanes, so only a
    handful of values are live at once (the fully unrolled 16-variable stack form exhausts solc's
    memory under via-IR)."""
    out = []

    def ld(i, rc=None):
        if rc is None:
            return f"mload(add(st, {32 * i}))"
        return f"sbox(add(mload(add(st, {32 * i})), {rc}))"

    def ext(rcs):
        for k in range(4):
            a, b, c, e = (ld(4 * k + j, None if rcs is None else rcs[4 * k + j]) for j in range(4))
            o = 128 * k
            out.append("{")
            out.append(f"let a := {a} let b := {b} let c := {c} let e := {e}")
            out.append("let t01 := add(a, b) let t23 := add(c, e) let t0123 := add(t01, t23)")
            out.append("let t01123 := add(t0123, b) let t01233 := add(t0123, e)")
            out.append(f"mstore(add(st, {o + 96}), add(t01233, add(a, a)))")
            out.append(f"mstore(add(st, {o + 32}), add(t01123, add(c, c)))")
            out.append(f"mstore(add(st, {o}), add(t01123, t01))")
            out.append(f"mstore(add(st, {o + 64}), add(t01233, t23))")
            out.append("}")
        out.append("{")
        for j in range(4):
            out.append(f"let u{j} := add(add({ld(j)}, {ld(4 + j)}), add({ld(8 + j)}, {ld(12 + j)}))")
        for i in range(16):
            out.append(f"mstore(add(st, {32 * i}), mod(add({ld(i)}, u{i % 4}), P))")
        out.append("}")

    out.append("function sbox(x) -> y { y := mulmod(mulmod(x, x, P), x, P) }")
    ext(None)
    for r in range(4):
        ext(d["rc_external_initial"][r])
    for r in range(20):
        out.append("{")
        out.append(f"let x0 := sbox(add(mload(st), {d['rc_internal'][r]}))")
        # Accumulate one term per statement (a 16-deep nested add is too deep for the stack).
        out.append("let sum := x0")
        for i in range(1, 16):
            out.append(f"sum := add(sum, {ld(i)})")
        out.append(f"mstore(st, mod(add(sum, mul(x0, {diag[0]})), P))")
        for i in range(1, 16):
            out.append(f"mstore(add(st, {32 * i}), mod(add(sum, mul({ld(i)}, {diag[i]})), P))")
        out.append("}")
    for r in range(4):
        ext(d["rc_external_final"][r])
    return out


def _mat_inv(m):
    """Invert a 16x16 matrix over GF(P) via Gauss-Jordan elimination."""
    n = len(m)
    a = [[m[i][j] % P for j in range(n)] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = next(r for r in range(col, n) if a[r][col] != 0)
        a[col], a[piv] = a[piv], a[col]
        inv_p = pow(a[col][col], P - 2, P)
        a[col] = [(x * inv_p) % P for x in a[col]]
        for r in range(n):
            if r != col and a[r][col] != 0:
                f = a[r][col]
                a[r] = [(a[r][c] - f * a[col][c]) % P for c in range(2 * n)]
    return [row[n:] for row in a]


def py_perm_inv(d, y):
    """Inverse of Poseidon2-KoalaBear-16 permutation (used for non-invertibility regression test)."""
    ext_inv = _mat_inv(d["external_matrix"])
    inn_inv = _mat_inv(d["internal_matrix"])
    mv = lambda m, v: [sum(m[i][j] * v[j] for j in range(16)) % P for i in range(16)]  # noqa: E731
    sbox_inv_exp = pow(3, -1, P - 1)
    s = list(y)
    for r in range(3, -1, -1):
        s = mv(ext_inv, s)
        s = [(pow(s[i], sbox_inv_exp, P) - d["rc_external_final"][r][i]) % P for i in range(16)]
    for r in range(19, -1, -1):
        s = mv(inn_inv, s)
        s[0] = (pow(s[0], sbox_inv_exp, P) - d["rc_internal"][r]) % P
    for r in range(3, -1, -1):
        s = mv(ext_inv, s)
        s = [(pow(s[i], sbox_inv_exp, P) - d["rc_external_initial"][r][i]) % P for i in range(16)]
    s = mv(ext_inv, s)
    return s


def py_compress(d, l, r):
    """2-to-1 feed-forward compression: C(a, b) = (permute(a || b)[0..8] + a) mod P."""
    la, rb = unpack(l), unpack(r)
    out = py_perm(d, la + rb)
    return pack([(out[i] + la[i]) % P for i in range(8)])


def main():
    d = json.load(open(sys.argv[1]))
    out_dir = sys.argv[2]
    diag = check_layers(d)
    m4_check()
    os.makedirs(os.path.join(out_dir, "src"), exist_ok=True)
    os.makedirs(os.path.join(out_dir, "test"), exist_ok=True)
    # Yul functions cannot see Solidity constants: spell P out.
    body = "\n".join("            " + re.sub(r"\bP\b", "0x7f000001", line) for line in perm_body_mem(d, diag))
    lib = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Poseidon2 over KoalaBear (p = 2^31 - 2^24 + 1), width 16, x^3 S-box, 4 + 20 + 4 rounds, with
/// Plonky3's default constants (`default_koalabear_poseidon2_16`). Generated by gen_p2sol.py.
/// The state stays in memory and each round is straight-line Yul (a reference implementation,
/// not a register-allocated one).
library Poseidon2KB16 {{
    uint256 internal constant P = 0x7f000001;

    /// Permutes `st` (16 canonical field elements) in place.
    function permute(uint256[16] memory st) internal pure {{
        assembly ("memory-safe") {{
{body}
        }}
    }}

    /// 2-to-1 feed-forward compression (Grassi et al., ePrint 2023/323 §5.2; Andreeva et al.,
    /// USENIX Security 2026 PA mode): digest = (permute(left || right)[0..8] + left) mod P.
    /// Digests are 8 canonical elements packed big-endian into 32-bit lanes of a uint256.
    function compress(uint256 left, uint256 right) internal pure returns (uint256 out) {{
        uint256[16] memory st;
        assembly ("memory-safe") {{
            for {{ let i := 0 }} lt(i, 8) {{ i := add(i, 1) }} {{
                let sh := shl(5, sub(7, i))
                mstore(add(st, shl(5, i)), and(shr(sh, left), 0xffffffff))
                mstore(add(st, shl(5, add(i, 8))), and(shr(sh, right), 0xffffffff))
            }}
        }}
        permute(st);
        assembly ("memory-safe") {{
            for {{ let i := 0 }} lt(i, 8) {{ i := add(i, 1) }} {{
                let sh := shl(5, sub(7, i))
                let lane := addmod(mload(add(st, shl(5, i))), and(shr(sh, left), 0xffffffff), 0x7f000001)
                out := or(out, shl(sh, lane))
            }}
        }}
    }}
}}
"""
    open(os.path.join(out_dir, "src", "Poseidon2KB16.sol"), "w").write(lib)

    vec_lines = []
    for k, t in enumerate(d["vectors"]):
        ins = ", ".join(str(x) for x in t["input"])
        outs = ", ".join(str(x) for x in t["output"])
        vec_lines.append(f"""
    function test_vector_{k}() public pure {{
        uint256[16] memory st = [uint256({ins.split(', ')[0]}), {', '.join(ins.split(', ')[1:])}];
        uint256[16] memory want = [uint256({outs.split(', ')[0]}), {', '.join(outs.split(', ')[1:])}];
        Poseidon2KB16.permute(st);
        for (uint256 i = 0; i < 16; i++) {{
            require(st[i] == want[i], "Poseidon2 vector mismatch");
        }}
    }}""")
    # Non-invertibility regression check in Python and Solidity:
    # For target digest D and arbitrary padding R, (a', b') = permute^{-1}(D || R) satisfies
    # permute(a' || b')[0..8] == D (breaking the old truncated-permutation mode in O(1)),
    # whereas feed-forward compress(a', b') != D.
    target_d = [11, 22, 33, 44, 55, 66, 77, 88]
    pad_r = [101, 202, 303, 404, 505, 606, 707, 808]
    inv_in = py_perm_inv(d, target_d + pad_r)
    assert py_perm(d, inv_in) == target_d + pad_r, "py_perm_inv failed"
    inv_l, inv_r = pack(inv_in[:8]), pack(inv_in[8:])
    target_d_packed = pack(target_d)
    ff_out = py_compress(d, inv_l, inv_r)
    assert ff_out != target_d_packed, "feed-forward compress must not be inverted by permute^{-1}(D || R)"

    for k, t in enumerate(d["vectors"]):
        l_p = pack(t["input"][:8])
        r_p = pack(t["input"][8:])
        c_want = py_compress(d, l_p, r_p)
        trunc_out = pack(t["output"][:8])
        diff_check = f'require(got != {trunc_out:#x}, "compress equals truncated permute");' if l_p != 0 else ""
        vec_lines.append(f"""
    function test_compress_vector_{k}() public pure {{
        uint256 got = Poseidon2KB16.compress({l_p:#x}, {r_p:#x});
        require(got == {c_want:#x}, "Poseidon2 feed-forward compress mismatch");
        {diff_check}
    }}""")

    inv_in_str = ", ".join(str(x) for x in inv_in)
    vec_lines.append(f"""
    function test_compress_non_invertible_via_perm_inv() public pure {{
        // (a', b') = permute^{{-1}}(D || R) inverts truncated permute, but must NOT invert compress.
        uint256[16] memory st = [uint256({inv_in_str.split(', ')[0]}), {', '.join(inv_in_str.split(', ')[1:])}];
        Poseidon2KB16.permute(st);
        uint256 truncOut;
        for (uint256 i = 0; i < 8; i++) {{
            truncOut |= st[i] << (32 * (7 - i));
        }}
        require(truncOut == {target_d_packed:#x}, "perm_inv witness does not match D");
        uint256 got = Poseidon2KB16.compress({inv_l:#x}, {inv_r:#x});
        require(got == {ff_out:#x}, "compress mismatch on perm_inv witness");
        require(got != {target_d_packed:#x}, "CRITICAL: compress inverted by permute^{{-1}}(D || R)");
    }}""")

    test = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{Poseidon2KB16}} from "../src/Poseidon2KB16.sol";

contract P2VectorsTest {{{''.join(vec_lines)}
}}
"""
    open(os.path.join(out_dir, "test", "P2.t.sol"), "w").write(test)
    print("diag", diag)


def py_perm(d, x):
    ext, inn = d["external_matrix"], d["internal_matrix"]
    mv = lambda m, v: [sum(m[i][j] * v[j] for j in range(16)) % P for i in range(16)]  # noqa: E731
    s = mv(ext, list(x))
    for r in range(4):
        s = [pow((s[i] + d["rc_external_initial"][r][i]) % P, 3, P) for i in range(16)]
        s = mv(ext, s)
    for r in range(20):
        s[0] = pow((s[0] + d["rc_internal"][r]) % P, 3, P)
        s = mv(inn, s)
    for r in range(4):
        s = [pow((s[i] + d["rc_external_final"][r][i]) % P, 3, P) for i in range(16)]
        s = mv(ext, s)
    return s


def pack(v):
    out = 0
    for i in range(8):
        out |= v[i] << (32 * (7 - i))
    return out


def unpack(x):
    return [(x >> (32 * (7 - i))) & 0xFFFFFFFF for i in range(8)]


def trees(d, out_dir):
    for t in d["vectors"]:
        assert py_perm(d, t["input"]) == t["output"], "python Poseidon2 mismatch"
    zeros, z = [], 0
    for _ in range(32):
        zeros.append(z)
        z = py_compress(d, z, z)
    zhex = "".join(f"{x:064x}" for x in zeros)
    src = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {{Poseidon2KB16}} from "./Poseidon2KB16.sol";

/// Append-only binary Merkle tree of depth 32 under Poseidon2-KoalaBear-16 2-to-1 compression
/// (248-bit digests, one storage word per node). Insert recomputes the root (32 compressions),
/// stores each left node it passes (`filled`), and keeps a 32-entry root history.
contract P2Tree {{
    uint256 internal constant DEPTH = 32;
    bytes internal constant ZEROS = hex"{zhex}";
    uint256[32] public filled;
    uint256[32] public roots;
    uint256 public size;

    /// `start` > 0 emulates a long-lived tree: `filled` is pre-populated with non-zero words.
    constructor(uint256 start) {{
        size = start;
        if (start > 0) {{
            for (uint256 i = 0; i < DEPTH; i++) {{
                filled[i] = uint256(keccak256(abi.encode(i))) >> 8;
                roots[i] = uint256(keccak256(abi.encode(i, 1))) >> 8;
            }}
        }}
    }}

    function insert(uint256 leaf) external returns (uint256 cur) {{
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
            // One call site, so the permutation is compiled once per contract.
            cur = Poseidon2KB16.compress(l, r);
            idx >>= 1;
        }}
        roots[(idx + size) % 32] = cur;
    }}
}}

/// Today's tree shape: append-only 4-ary Merkle tree of depth 16 under Keccak-256 (128-byte
/// node input), same insert pattern: the root is recomputed (16 hashes), each node with free
/// slots to its right is stored (`filled[level][pos]`), 32-entry root history.
contract Keccak4Tree {{
    uint256 internal constant DEPTH = 16;
    bytes32[3][16] public filled;
    bytes32[32] public roots;
    uint256 public size;

    constructor(uint256 start) {{
        size = start;
        if (start > 0) {{
            for (uint256 i = 0; i < DEPTH; i++) {{
                for (uint256 j = 0; j < 3; j++) {{
                    filled[i][j] = keccak256(abi.encode(i, j));
                }}
                roots[i] = keccak256(abi.encode(i, 7));
            }}
        }}
    }}

    function insert(bytes32 leaf) external returns (bytes32 cur) {{
        uint256 idx = size;
        size = idx + 1;
        cur = leaf;
        bytes32 zero;
        for (uint256 level = 0; level < DEPTH; level++) {{
            uint256 pos = idx & 3;
            bytes32[4] memory kids;
            for (uint256 j = 0; j < 4; j++) {{
                kids[j] = j < pos ? filled[level][j] : (j == pos ? cur : zero);
            }}
            if (pos < 3) filled[level][pos] = cur;
            cur = keccak256(abi.encode(kids));
            zero = keccak256(abi.encode(zero, zero, zero, zero));
            idx >>= 2;
        }}
        roots[(idx + size) % 32] = cur;
    }}
}}

/// `n` chained compressions, for the per-compression cost.
contract P2Bench {{
    function run(uint256 n, uint256 x) external pure returns (uint256) {{
        for (uint256 i = 0; i < n; i++) {{
            x = Poseidon2KB16.compress(x, x ^ i);
        }}
        return x;
    }}
}}
"""
    open(os.path.join(out_dir, "src", "Trees.sol"), "w").write(src)
    return zeros


if __name__ == "__main__":
    main()
    if len(sys.argv) > 2:
        trees(json.load(open(sys.argv[1])), sys.argv[2])
        print("trees written")
