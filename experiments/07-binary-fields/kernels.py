#!/usr/bin/env python3
"""Generate experiment 07's Yul kernels: binary-field multiplication on Monad, four ways.

  python3 kernels.py      # write out/kernels/*.yul and out/t8_table.bin

The output is not committed: measure.py regenerates it before compiling.

One Yul object per field (`bfields.py`): gf128, gf192 (pentanomial basis) and tower192 (Plonky3's
Poly192, the field Flock's verifier computes in). Each multiplication design is a Yul function,
called UNROLL times per loop iteration, so gas per multiplication includes a function call, as in
experiment 02.

Designs:
- kron: carry-less product from integer MUL on five interleaved residue-class masks
  (experiment 02's method; its GF(2^128) function is imported from
  experiments/02-field-kernels/gen_kernels.py unchanged). GF(2^192) multiplies the 192-bit x by
  the three 64-bit pieces of y: 75 MULs. The tower multiplies limbs packed 128 bits apart: 125 MULs.
- c4: 4-bit windowed comb. A 16-word table clmul(x, u), u < 16, is written to memory for every
  multiplication, then y is consumed a nibble at a time (32 lookups for 128 bits, 48 for 192).
- c4f: the same comb when one operand s is fixed: its table is set up once, before the loop.
- c8f: 8-bit comb with a fixed operand: a 256-word table clmul(s, u), u < 256 (16 or 24 lookups).
- t8: one global table of every 8x8-bit carry-less product, 65,536 two-byte entries (128 KiB):
  256 or 576 lookups per multiplication.
- reduce: the reduction alone (inline), to separate it from the carry-less product.

Table setup, selected by the `mode` byte of the calldata:
  mode 0: none (the baseline for measuring setup cost);
  mode 1: generate the table at runtime;
  mode 2: copy it: CODECOPY of a table embedded in the kernel's own code (c4f, c8f: possible only
          for a constant operand, fixed when the code is generated), or EXTCODECOPY from a separate
          contract holding nothing but the table (t8: at 131,072 bytes it fills the whole 128 KiB
          code limit, so it cannot share a contract with a verifier).

Calldata: byte 0 kernel id, bytes 1..4 iteration count n, byte 5 mode, bytes 6..9 pad (an empty
loop run before everything else, so that transactions with n = 0 still execute more gas than the
calldata floor and their execution gas can be read). Words at X, Y, S, H, L, TADDR follow.
"""

from __future__ import annotations

import argparse
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
EXP02 = os.path.join(ROOT, "experiments", "02-field-kernels")
sys.path.insert(0, HERE)
sys.path.insert(0, EXP02)

import gen_kernels as G02  # noqa: E402  (experiment 02's generator: Binary, hx, indent)
from bfields import GF128, GF192, TOWER, clmul  # noqa: E402

hx, indent = G02.hx, G02.indent

UNROLL = 8
OUT = os.path.join(HERE, "out")
KDIR = os.path.join(OUT, "kernels")

# Calldata word offsets.
X, Y, S, H, L, TADDR = 32, 64, 96, 128, 160, 192
END = 224

T8_BYTES = 65536 * 2

M64 = 2**64 - 1
M128 = 2**128 - 1
M192 = 2**192 - 1

# Residue classes mod 5 over all 256 bit positions (see experiment 02's Binary for why 5).
IN5 = [sum(1 << k for k in range(256) if k % 5 == r) for r in range(5)]

# (id, name, unit, setup modes)
POLY_KERNELS = [
    (0, "empty", "loop overhead", ()),
    (1, "kron", "one multiplication, both operands variable", ()),
    (2, "c4", "one multiplication, both operands variable (16-word table of x built each time)", ()),
    (3, "c4f", "one multiplication by a fixed operand, 16-word table set up once", ("gen", "codecopy")),
    (4, "c8f", "one multiplication by a fixed operand, 256-word table set up once", ("gen", "codecopy")),
    (5, "t8", "one multiplication, both operands variable, global 8x8 table set up once", ("gen", "extcodecopy")),
    (6, "reduce", "one reduction of an unreduced product", ()),
]
TOWER_KERNELS = [
    (0, "empty", "loop overhead", ()),
    (1, "kron", "one multiplication, both operands variable", ()),
    (7, "mul_base", "one GF(2^64) x GF(2^192) multiplication", ()),
]
MODES = {"none": 0, "gen": 1, "codecopy": 2, "extcodecopy": 2}


def kernels_for(f):
    return TOWER_KERNELS if f is TOWER else POLY_KERNELS


def const_operand(f) -> int:
    """The fixed operand of the code-embedded c4f/c8f tables (mode 2)."""
    return random.Random(f"exp07/const/{f.name}").getrandbits(f.n) | 1


def c_table(s: int, size: int) -> bytes:
    return b"".join(clmul(s, u).to_bytes(32, "big") for u in range(size))


def t8_table() -> bytes:
    """Entry (a, b) = clmul(a, b) as two big-endian bytes at offset 512 a + 2 b."""
    return b"".join(clmul(a, b).to_bytes(2, "big") for a in range(256) for b in range(256))


class Gen(G02.Binary):
    """Statement emitter; inherits experiment 02's GF(2^128) Kronecker code and reduction."""

    def __init__(self, f):
        super().__init__(f)

    # ---- shared pieces ----
    def k5_function(self):
        """k5(a0..a4, b) -> p: carry-less product of a (given as its five class masks) and b."""
        if "k5" in self.functions:
            return
        body = [f"let b{s} := and(b, {hx(IN5[s])})" for s in range(5)]
        for t in range(5):
            terms = [f"mul(a{r}, b{(t - r) % 5})" for r in range(5)]
            body.append(f"let u{t} := {terms[0]}")
            body += [f"u{t} := xor(u{t}, {term})" for term in terms[1:]]
        body.append(f"p := or(or(and(u0, {hx(IN5[0])}), and(u1, {hx(IN5[1])})), "
                    f"or(and(u2, {hx(IN5[2])}), or(and(u3, {hx(IN5[3])}), and(u4, {hx(IN5[4])}))))")
        self.functions["k5"] = "function k5(a0, a1, a2, a3, a4, b) -> p {\n" + indent(body, 1) + "\n}"

    def masks(self, v, names):
        return [f"let {names[r]} := and({v}, {hx(IN5[r])})" for r in range(5)]

    def red192_lines(self, hi, lo):
        """x^192 = x^7 + x^2 + x + 1: fold bits 192..382, then the at most 6 bits that spill."""
        hz, t, t2, r = self.fresh("hz"), self.fresh("t"), self.fresh("t"), self.fresh("r")
        return [
            f"let {hz} := or(shl(64, {hi}), shr(192, {lo}))",
            f"let {t} := xor(xor({hz}, shl(1, {hz})), xor(shl(2, {hz}), shl(7, {hz})))",
            f"let {t2} := shr(192, {t})",
            f"let {r} := xor(and(xor({lo}, {t}), {hx(M192)}), "
            f"xor(xor({t2}, shl(1, {t2})), xor(shl(2, {t2}), shl(7, {t2}))))",
        ], r

    def reduce_any(self, parts):
        """Reduce an unreduced product given as ('one', z) or ('two', hi, lo)."""
        if self.f is GF128:
            return self.reduce_lines(parts[1])
        return self.red192_lines(parts[1], parts[2])

    def combine_thirds(self, p0, p1, p2):
        """p0 + p1 x^64 + p2 x^128 as two words (hi, lo)."""
        hi, lo = self.fresh("hi"), self.fresh("lo")
        return [f"let {lo} := xor(xor({p0}, shl(64, {p1})), shl(128, {p2}))",
                f"let {hi} := xor(shr(192, {p1}), shr(128, {p2}))"], ("two", hi, lo)

    def function(self, name, args, lines, r):
        self.functions[name] = f"function {name}({', '.join(args)}) -> r {{\n" + indent(lines + [f"r := {r}"], 1) + "\n}"

    # ---- kron ----
    def kron(self):
        if self.f is GF128:
            self.mul("x", "y")                       # registers experiment 02's g_mul
            return "g_mul"
        self.k5_function()
        a = [f"a{r}" for r in range(5)]
        if self.f is GF192:
            lines = self.masks("x", a)
            lines += [f"let p0 := k5({', '.join(a)}, and(y, {hx(M64)}))",
                      f"let p1 := k5({', '.join(a)}, and(shr(64, y), {hx(M64)}))",
                      f"let p2 := k5({', '.join(a)}, shr(128, y))"]
            lc, parts = self.combine_thirds("p0", "p1", "p2")
            lr, r = self.reduce_any(parts)
            self.function("k_mul", ["x", "y"], lines + lc + lr, r)
            return "k_mul"
        # Tower: x0 | x1 << 128 times each limb of y, then x2 times (y0 | y1 << 128) and y2.
        self.tower_red_function()
        lines = [f"let xa := or(and(x, {hx(M64)}), shl(128, and(shr(64, x), {hx(M64)})))"]
        lines += self.masks("xa", a)
        lines += [f"let q0 := k5({', '.join(a)}, and(y, {hx(M64)}))",
                  f"let q1 := k5({', '.join(a)}, and(shr(64, y), {hx(M64)}))",
                  f"let q2 := k5({', '.join(a)}, shr(128, y))",
                  "let x2 := shr(128, x)"]
        lines += [f"{a[r]} := and(x2, {hx(IN5[r])})" for r in range(5)]
        lines += [f"let q3 := k5({', '.join(a)}, or(and(y, {hx(M64)}), shl(128, and(shr(64, y), {hx(M64)}))))",
                  f"let q4 := k5({', '.join(a)}, shr(128, y))",
                  # p_m = sum of x_i y_j over i + j = m; q0 = x0y0 | x1y0<<128, q1 = x0y1 | x1y1<<128,
                  # q2 = x0y2 | x1y2<<128, q3 = x2y0 | x2y1<<128, q4 = x2y2.
                  "let p3 := xor(shr(128, q2), shr(128, q3))",
                  f"let c0 := xor(and(q0, {hx(M128)}), p3)",
                  f"let c1 := xor(xor(xor(shr(128, q0), and(q1, {hx(M128)})), p3), q4)",
                  f"let c2 := xor(xor(xor(shr(128, q1), and(q2, {hx(M128)})), and(q3, {hx(M128)})), q4)"]
        self.function("t_mul", ["x", "y"], lines, "t_red(c0, c1, c2)")
        return "t_mul"

    def tower_red_function(self):
        """t_red(c0, c1, c2): y^3 = y + 1 already applied; reduce each 127-bit c_k mod the GF(2^64)
        polynomial, c0 and c2 in parallel (packed 128 bits apart)."""
        if "t_red" in self.functions:
            return
        hm = M64 | (M64 << 128)
        t2m = 0xF | (0xF << 128)
        body = [
            "let cc := or(c0, shl(128, c2))",
            f"let h := and(shr(64, cc), {hx(hm)})",
            "let t := xor(xor(h, shl(1, h)), xor(shl(3, h), shl(4, h)))",
            f"let t2 := and(shr(64, t), {hx(t2m)})",
            f"let rr := xor(and(xor(cc, t), {hx(hm)}), xor(xor(t2, shl(1, t2)), xor(shl(3, t2), shl(4, t2))))",
            "let h1 := shr(64, c1)",
            "let u := xor(xor(h1, shl(1, h1)), xor(shl(3, h1), shl(4, h1)))",
            "let u2 := shr(64, u)",
            f"let r1 := xor(and(xor(c1, u), {hx(M64)}), xor(xor(u2, shl(1, u2)), xor(shl(3, u2), shl(4, u2))))",
        ]
        self.function("t_red", ["c0", "c1", "c2"], body, "or(rr, shl(64, r1))")

    def tower_mul_base(self):
        self.k5_function()
        self.tower_red_function()
        a = [f"a{r}" for r in range(5)]
        lines = self.masks("s", a)
        lines += [f"let q := k5({', '.join(a)}, or(and(x, {hx(M64)}), shl(128, and(shr(64, x), {hx(M64)}))))",
                  f"let q2 := k5({', '.join(a)}, shr(128, x))"]
        self.function("t_mulb", ["x", "s"], lines, f"t_red(and(q, {hx(M128)}), shr(128, q), q2)")
        return "t_mulb"

    # ---- combs ----
    def c4_build_lines(self, v):
        v2, v4, v8, v3, v12 = (self.fresh(p) for p in ("v2", "v4", "v8", "v3", "v12"))
        lines = [f"let {v2} := shl(1, {v})", f"let {v4} := shl(2, {v})", f"let {v8} := shl(3, {v})",
                 f"let {v3} := xor({v}, {v2})", f"let {v12} := xor({v4}, {v8})"]
        base = {1: v, 2: v2, 3: v3, 4: v4, 8: v8, 12: v12}
        for u in range(1, 16):
            if u in base:
                e = base[u]
            else:
                hi_, lo_ = u & 12, u & 3
                e = f"xor({base[hi_]}, {base[lo_]})"
            lines.append(f"mstore({32 * u}, {e})")
        return lines

    @staticmethod
    def addr(y, i, w):
        """Byte address of table entry (window i of y, w bits wide), table of 32-byte words at 0."""
        mask = ((1 << w) - 1) << 5
        s = w * i - 5
        if s > 0:
            return f"and(shr({s}, {y}), {hx(mask)})"
        return f"and(shl({-s}, {y}), {hx(mask)})"

    def comb_lines(self, y, w):
        """Lookups of y's w-bit windows in the table at memory 0, then the reduction."""
        nwin = self.f.n // w
        if self.f is GF128:
            groups = [range(nwin)]
        else:
            per = 64 // w
            groups = [range(k * per, (k + 1) * per) for k in range(3)]
        lines, parts = [], []
        for g in groups:
            p = self.fresh("p")
            first = g[0]
            for i in g:
                sh = w * (i - first)
                e = f"mload({self.addr(y, i, w)})"
                e = f"shl({sh}, {e})" if sh else e
                lines.append(f"let {p} := {e}" if i == first else f"{p} := xor({p}, {e})")
            parts.append(p)
        if self.f is GF128:
            lr, r = self.reduce_any(("one", parts[0]))
            return lines + lr, r
        lc, prt = self.combine_thirds(*parts)
        lr, r = self.reduce_any(prt)
        return lines + lc + lr, r

    def c4(self):
        lb = self.c4_build_lines("x")
        lc, r = self.comb_lines("y", 4)
        self.function("c4_mul", ["x", "y"], lb + lc, r)
        return "c4_mul"

    def c4f(self):
        lc, r = self.comb_lines("y", 4)
        self.function("c4_look", ["y"], lc, r)
        return "c4_look"

    def c8f(self):
        lc, r = self.comb_lines("y", 8)
        self.function("c8_look", ["y"], lc, r)
        body = ["mstore(32, s)"]
        for u in range(1, 128):
            e = self.fresh("e")
            body += ["{", f"    let {e} := shl(1, mload({32 * u}))", f"    mstore({64 * u}, {e})",
                     f"    mstore({64 * u + 32}, xor({e}, s))", "}"]
        self.functions["c8_gen"] = "function c8_gen(s) {\n" + indent(body, 1) + "\n}"
        return "c8_look"

    # ---- global 8x8 table ----
    def t8(self):
        nb = self.f.n // 8

        def a_off(i):     # byte i of x, times 512
            s = 8 * i - 9
            return f"and(shr({s}, x), 0x1fe00)" if s > 0 else f"and(shl({-s}, x), 0x1fe00)"

        def b_off(j):     # byte j of y, times 2
            return f"and(shr({8 * j - 1}, y), 0x1fe)" if j else "and(shl(1, y), 0x1fe)"

        groups = [range(nb)] if self.f is GF128 else [range(8 * k, 8 * k + 8) for k in range(3)]
        lines, parts = [], []
        for g in groups:
            p = self.fresh("p")
            lines.append(f"let {p} := 0")
            for j in g:
                bj = self.fresh("bj")
                lines.append(f"let {bj} := {b_off(j)}")
                for i in range(nb):
                    sh = 8 * (i + j - g[0])
                    e = f"shr(240, mload(or({a_off(i)}, {bj})))"
                    e = f"shl({sh}, {e})" if sh else e
                    lines.append(f"{p} := xor({p}, {e})")
            parts.append(p)
        if self.f is GF128:
            lr, r = self.reduce_any(("one", parts[0]))
            self.function("t8_mul", ["x", "y"], lines + lr, r)
        else:
            lc, prt = self.combine_thirds(*parts)
            lr, r = self.reduce_any(prt)
            self.function("t8_mul", ["x", "y"], lines + lc + lr, r)
        self.t8_gen_function()
        return "t8_mul"

    def t8_gen_function(self):
        """Fill memory [0, 131072) with the 8x8 table. Row a (512 bytes, 16 words) holds clmul(a, b)
        for b < 256. Word 0 of row a follows from row a >> 1; word g is word 0 xor clmul(a, g) << 4
        broadcast to all 16 entries, so the 15 other words are a Gray-code walk of four xors."""
        e0 = sum(t << (16 * (15 - t)) for t in range(16))
        bc = sum(1 << (16 * t) for t in range(16))
        gray = [i ^ (i >> 1) for i in range(16)]
        body = ["for { let a := 1 } lt(a, 256) { a := add(a, 1) } {",
                "    let row := shl(9, a)",
                f"    let w := xor(shl(1, mload(shl(9, shr(1, a)))), mul(and(a, 1), {hx(e0)}))",
                "    mstore(row, w)"]
        for g in (1, 2, 4, 8):
            body.append(f"    let b{g} := mul(shl(4, and(shr({16 * (15 - g)}, w), 0xffff)), {hx(bc)})")
        for i in range(1, 16):
            flip = gray[i] ^ gray[i - 1]
            body.append(f"    w := xor(w, b{flip})")
            body.append(f"    mstore(add(row, {32 * gray[i]}), w)")
        body.append("}")
        self.functions["t8_gen"] = "function t8_gen() {\n" + indent(body, 1) + "\n}"

    # ---- reduction alone ----
    def reduce_kernel_lines(self):
        if self.f is GF128:
            lr, r = self.reduce_lines("z")
            return ["let z := or(hs, x)"] + lr, r
        lr, r = self.red192_lines("h", "or(ls, x)")
        return lr, r


def pad_lines():
    return ["let off := 0", "for { let i := 0 } lt(i, pad) { i := add(i, 1) } { off := add(off, 1) }"]


def loop(body):
    return (["for { let i := 0 } lt(i, n) { i := add(i, 1) } {"]
            + ["    " + ln for ln in "\n".join(body).split("\n")]
            + ["    off := xor(off, 1)", "}"])


RET = ["mstore(0, x)", "mstore(32, off)", "return(0, 64)"]


def two_operand(fn, setup=()):
    body = []
    for u in range(UNROLL):
        body.append(f"x := {fn}(x, y)" if u % 2 == 0 else f"y := {fn}(y, x)")
    return ([f"let x := calldataload({X})", f"let y := calldataload({Y})"] + pad_lines() + list(setup)
            + loop(body) + ["x := xor(x, y)"] + RET)


def fixed_operand(fn, setup):
    body = [f"x := {fn}(x)"] * UNROLL
    return ([f"let x := calldataload({X})", f"let s := calldataload({S})"] + pad_lines() + list(setup)
            + loop(body) + RET)


def setup_switch(gen, copy):
    return ["switch mode", "case 1 {"] + ["    " + g for g in gen] + ["}", "case 2 {"] + ["    " + c for c in copy] + ["}"]


def kernel_body(e: Gen, name: str):
    f = e.f
    if name == "empty":
        return pad_lines() + ["let x := 0"] + loop([]) + RET
    if name == "kron":
        return two_operand(e.kron())
    if name == "c4":
        return two_operand(e.c4())
    if name == "c4f":
        fn = e.c4f()
        return fixed_operand(fn, setup_switch(e.c4_build_lines("s"),
                                              ['datacopy(0, dataoffset("c4tab"), datasize("c4tab"))']))
    if name == "c8f":
        fn = e.c8f()
        return fixed_operand(fn, setup_switch(["c8_gen(s)"],
                                              ['datacopy(0, dataoffset("c8tab"), datasize("c8tab"))']))
    if name == "t8":
        fn = e.t8()
        return two_operand(fn, setup_switch(["t8_gen()"], [f"extcodecopy(calldataload({TADDR}), 0, 0, {T8_BYTES})"]))
    if name == "reduce":
        lr, r = e.reduce_kernel_lines()
        body = []
        for _ in range(UNROLL):
            body += ["{"] + ["    " + ln for ln in lr] + [f"    x := {r}", "}"]
        if f is GF128:
            init = [f"let x := calldataload({X})", f"let hs := shl(128, calldataload({H}))"]
        else:
            init = [f"let x := calldataload({X})", f"let h := calldataload({H})",
                    f"let ls := shl(192, calldataload({L}))"]
        return init + pad_lines() + loop(body) + RET
    if name == "mul_base":
        fn = e.tower_mul_base()
        return ([f"let x := calldataload({X})", f"let s := and(calldataload({S}), {hx(M64)})"] + pad_lines()
                + loop([f"x := {fn}(x, s)"] * UNROLL) + RET)
    raise ValueError(name)


def source(f) -> str:
    e = Gen(f)
    cases = [(kid, name, kernel_body(e, name)) for kid, name, _, _ in kernels_for(f)]
    lines = [f"/// Experiment 07 multiplication kernels: {f.label}, {f.source}.",
             "/// Generated by kernels.py; do not edit.",
             f'object "K_{f.name}" {{',
             '    code { datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }',
             '    object "runtime" {', "        code {",
             "            let n := and(shr(216, calldataload(0)), 0xffffffff)",
             "            let mode := byte(5, calldataload(0))",
             "            let pad := and(shr(176, calldataload(0)), 0xffffffff)",
             "            switch shr(248, calldataload(0))"]
    for kid, name, body in cases:
        lines.append(f"            case {kid} {{ // {name}")
        lines.append(indent(body, 4))
        lines.append("            }")
    lines.append("            default { revert(0, 0) }")
    for fn in e.functions.values():
        lines.append(indent([fn], 3))
    lines.append("        }")
    if f is not TOWER:
        s = const_operand(f)
        lines.append(f'        data "c4tab" hex"{c_table(s, 16).hex()}"')
        lines.append(f'        data "c8tab" hex"{c_table(s, 256).hex()}"')
    lines += ["    }", "}", ""]
    return "\n".join(lines)


def write_all() -> str:
    os.makedirs(KDIR, exist_ok=True)
    for f in (GF128, GF192, TOWER):
        with open(os.path.join(KDIR, f"{f.name}.yul"), "w") as fh:
            fh.write(source(f))
    with open(os.path.join(OUT, "t8_table.bin"), "wb") as fh:
        fh.write(t8_table())
    return KDIR


def main(argv=None) -> int:
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args(argv)
    print(os.path.relpath(write_all(), HERE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
