#!/usr/bin/env python3
"""Generate the Yul kernels of experiment 02, one Yul object per field.

  python3 gen_kernels.py            # write kernels/*.yul
  python3 gen_kernels.py --check    # fail if kernels/*.yul are not current

Every kernel runs a loop of n iterations (n from calldata) and returns two
words, so gas can be fitted as a line in n. Extension and GF(2^128)
multiplication and every inversion are Yul functions (inlining the
multiplication made solc spill and, for degree 6, never finish); the other
operations are emitted inline.

Calldata: byte 0 is the kernel id, bytes 1..4 the iteration count n
(big-endian), the rest of word 0 is zero. Field data follows at offset 32 in
the layout given by `Layout`. Kernels revert on any non-canonical element.

Element representation inside the kernels is one 256-bit word per element:
- extensions of 31-bit fields: 32-bit lanes, coefficient i in bits
  [224 - 32i, 256 - 32i), which is exactly what `calldataload` returns for
  the big-endian calldata encoding, so loading needs only a mask;
- Goldilocks extensions: the same with 64-bit lanes;
- P191, BN254 Fr: the value; GF(2^128): the 128-bit value.
"""

from __future__ import annotations

import argparse
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from fields import FIELDS, BinaryField, ExtField, PrimeField  # noqa: E402

UNROLL = 8
OUT = os.path.join(HERE, "kernels")

# id, name, unroll, what one unit of work is
KERNELS = [
    (0, "empty", 1, "loop overhead: one iteration of the loop with only the ring toggle"),
    (1, "add", UNROLL, "one extension addition, both operands in registers"),
    (2, "mul", UNROLL, "one extension multiplication, both operands in registers"),
    (3, "mul_base", UNROLL, "one extension-by-base-field multiplication"),
    (4, "inv", 1, "one extension inversion (base inversion by Fermat in the EVM)"),
    (5, "inv_modexp", 1, "one extension inversion (base inversion by the MODEXP precompile)"),
    (6, "load_nocheck", UNROLL, "read one element from calldata WITHOUT the range check (control)"),
    (7, "load", UNROLL, "read one element from calldata with the canonical range check"),
    (8, "add_cd", UNROLL, "read one element with its range check, then add it"),
    (9, "mul_cd", UNROLL, "read one element with its range check, then multiply by it"),
    (10, "sumcheck2", 1, "one degree-2 sumcheck round: read, transcript, challenge, evaluate"),
    (11, "sumcheck3", 1, "one degree-3 sumcheck round: read, transcript, challenge, evaluate"),
    (12, "leaf16", 1, "open one Merkle leaf of 16 base-field elements: range checks and Keccak"),
]
MERKLE_KERNELS = [
    (0, "empty", 1, "loop overhead"),
    (1, "merkle2", 1, "one 2-to-1 Keccak-256 Merkle step, 32-byte digests"),
    (2, "merkle4", 1, "one 4-to-1 Keccak-256 Merkle step, 32-byte digests"),
]


def kernels_for(f):
    if isinstance(f, BinaryField):
        return [k for k in KERNELS if k[1] != "inv_modexp"]
    return KERNELS


class Layout:
    """Byte offsets of the field data in calldata (same for every kernel)."""

    def __init__(self, f):
        eb, bb = f.elem_bytes, f.base_bytes
        self.A = 32                    # first accumulator x0
        self.Y = self.A + eb           # second accumulator y0
        self.S = self.Y + eb           # base-field scalar s
        self.RING = self.S + bb        # 2 x UNROLL elements read by the load kernels
        self.ST = self.RING + 2 * UNROLL * eb   # transcript state (32 bytes)
        self.SC = self.ST + 32         # 2 sumcheck rounds of 3 elements each
        self.LF = self.SC + 6 * eb     # 2 leaves of 16 base elements each
        self.END = self.LF + 32 * bb
        # Each loop alternates between two copies of its data, so the
        # optimizer cannot hoist calldata reads out of the loop.
        self.TOG_RING = self.RING ^ (self.RING + UNROLL * eb)
        self.TOG_SC = self.SC ^ (self.SC + 3 * eb)
        self.TOG_LF = self.LF ^ (self.LF + 16 * bb)


# solc's Yul optimizer rewrites wide constants with trailing zero bits (the
# lane masks) into SHL/SUB expressions that are recomputed at every use, which
# roughly doubles the cost of a range check. A wide constant is therefore
# emitted as an opaque PUSHn through `verbatim`, which costs exactly what a
# literal PUSH costs (3 gas) and which the optimizer cannot rewrite.
OPAQUE_ABOVE = 1 << 64


def hx(v: int) -> str:
    if v >= OPAQUE_ABOVE:
        n = (v.bit_length() + 7) // 8
        return f'verbatim_0i_1o(hex"{0x5f + n:02x}{v:0{2 * n}x}")'
    return hex(v) if v > 9 else str(v)


def fold(op: str, terms):
    terms = list(terms)
    assert terms
    out = terms[0]
    for t in terms[1:]:
        out = f"{op}({out}, {t})"
    return out


class Emit:
    """Base: emits Yul statement lists; every value gets a fresh name."""

    def __init__(self, f):
        self.f = f
        self.n = 0
        self.functions = {}

    def fresh(self, p="t"):
        self.n += 1
        return f"{p}_{self.n}"

    # Every op returns (lines, result_name).


# --------------------------------------------------------------------------
# Extensions of small prime fields


class SmallExt(Emit):
    def __init__(self, f: ExtField):
        super().__init__(f)
        self.P = f.p
        self.d = f.d
        self.lb = f.lane_bits
        self.mask = (1 << self.lb) - 1
        self.R = f.reduction_matrix()
        lanes = range(self.d)
        self.TOP = sum(self.mask << self.sh(i) for i in lanes)
        if self.lb == 32:
            self.HIGH = sum(0x80000000 << self.sh(i) for i in lanes)
            self.LOW31 = sum(0x7FFFFFFF << self.sh(i) for i in lanes)
            self.BIAS = sum((2**31 - self.P) << self.sh(i) for i in lanes)
            self.LSB = sum(1 << self.sh(i) for i in lanes)
            self.PL = sum(self.P << self.sh(i) for i in lanes)

    def sh(self, i):
        return 256 - self.lb * (i + 1)

    def lane(self, w, i):
        s = self.sh(i)
        if s + self.lb == 256:
            return f"shr({s}, {w})"
        if s == 0:
            return f"and({w}, {hx(self.mask)})"
        return f"and(shr({s}, {w}), {hx(self.mask)})"

    def pack(self, cs):
        terms = [f"shl({self.sh(i)}, {c})" if self.sh(i) else c for i, c in enumerate(cs)]
        return fold("or", terms)

    # ---- calldata ----
    def masked(self, off):
        if self.lb * self.d == 256:
            return f"calldataload({off})"
        return f"and(calldataload({off}), {hx(self.TOP)})"

    def load(self, off, check=True):
        w = self.fresh("w")
        lines = [f"let {w} := {self.masked(off)}"]
        if check:
            lines.append(f"if {self.bad(w)} {{ revert(0, 0) }}")
        return lines, w

    def bad(self, w, d=None, high=None, low=None, bias=None):
        """Nonzero iff some lane of w is >= p."""
        if self.lb == 32:
            high = high or self.HIGH
            low = low or self.LOW31
            bias = bias or self.BIAS
            return f"and(or({w}, add(and({w}, {hx(low)}), {hx(bias)})), {hx(high)})"
        d = d or self.d
        return fold("or", [f"gt({self.lane(w, i)}, {hx(self.P - 1)})" for i in range(d)])

    def load_base(self, off):
        x = self.fresh("s")
        lines = [f"let {x} := shr({256 - self.lb}, calldataload({off}))",
                 f"if gt({x}, {hx(self.P - 1)}) {{ revert(0, 0) }}"]
        return lines, x

    # ---- arithmetic ----
    def add(self, a, b):
        r = self.fresh("r")
        if self.lb == 32:
            s = self.fresh("s")
            return [f"let {s} := add({a}, {b})",
                    f"let {r} := sub({s}, mul(and(shr(31, add({s}, {hx(self.BIAS)})), {hx(self.LSB)}), {hx(self.P)}))"], r
        cs = [f"addmod({self.lane(a, i)}, {self.lane(b, i)}, {hx(self.P)})" for i in range(self.d)]
        return [f"let {r} := {self.pack(cs)}"], r

    def sub(self, a, b):
        r = self.fresh("r")
        if self.lb == 32:
            s = self.fresh("s")
            return [f"let {s} := add({a}, sub({hx(self.PL)}, {b}))",
                    f"let {r} := sub({s}, mul(and(shr(31, add({s}, {hx(self.BIAS)})), {hx(self.LSB)}), {hx(self.P)}))"], r
        cs = [f"addmod({self.lane(a, i)}, sub({hx(self.P)}, {self.lane(b, i)}), {hx(self.P)})" for i in range(self.d)]
        return [f"let {r} := {self.pack(cs)}"], r

    def _unpack(self, w, tag):
        names = [self.fresh(tag) for _ in range(self.d)]
        return [f"let {n} := {self.lane(w, i)}" for i, n in enumerate(names)], names

    def _products(self, a, b, m):
        d = self.d
        return [f"mul({a[i]}, {b[m - i]})" for i in range(max(0, m - d + 1), min(d, m + 1))]

    def _coeff_exprs(self, a, b, ks):
        """Lines and expressions for output coefficients ks of a*b (lanes a, b)."""
        d, R, P = self.d, self.R, self.P
        lines, high = [], {}
        nterms = {m: len(self._products(a, b, m)) for m in range(2 * d - 1)}
        for m in range(d, 2 * d - 1):
            uses = [k for k in ks if R[k][m] != 0]
            if not uses:
                continue
            e = fold("add", self._products(a, b, m))
            if len(uses) > 1:
                h = self.fresh("h")
                lines.append(f"let {h} := {e}")
                high[m] = h
            else:
                high[m] = e
        out = {}
        maxprod = (P - 1) ** 2
        for k in ks:
            pos = list(self._products(a, b, k))
            neg, negmax = [], 0
            for m in range(d, 2 * d - 1):
                c = R[k][m]
                if c == 0:
                    continue
                term = high[m] if abs(c) == 1 else f"mul({hx(abs(c))}, {high[m]})"
                if c > 0:
                    pos.append(term)
                else:
                    neg.append(term)
                    negmax += abs(c) * nterms[m] * maxprod
            e = fold("add", pos)
            if neg:
                bias = P * (-(-negmax // P))
                e = f"add({e}, sub({hx(bias)}, {fold('add', neg)}))"
            out[k] = f"mod({e}, {hx(P)})"
        return lines, out

    def mul_body(self, a, b):
        """Schoolbook product with lazy reduction: one MOD per output coefficient."""
        la, av = self._unpack(a, "a")
        lb_, bv = self._unpack(b, "b")
        lines, exprs = self._coeff_exprs(av, bv, list(range(self.d)))
        r = self.fresh("r")
        for k in range(self.d):
            term = f"shl({self.sh(k)}, {exprs[k]})" if self.sh(k) else exprs[k]
            lines.append(f"let {r} := {term}" if k == 0 else f"{r} := or({r}, {term})")
        return la + lb_ + lines, r

    def mul(self, a, b):
        if "e_mul" not in self.functions:
            lines, r = self.mul_body("a", "b")
            self.functions["e_mul"] = "function e_mul(a, b) -> r {\n" + indent(lines + [f"r := {r}"], 1) + "\n}"
        r = self.fresh("r")
        return [f"let {r} := e_mul({a}, {b})"], r

    def mul_base(self, a, s):
        r = self.fresh("r")
        cs = [f"mulmod({self.lane(a, i)}, {s}, {hx(self.P)})" for i in range(self.d)]
        return [f"let {r} := {self.pack(cs)}"], r

    def frob(self, a):
        M = self.f.frobenius_matrix()
        la, av = self._unpack(a, "x")
        cs = []
        for k in range(self.d):
            terms = []
            for i in range(self.d):
                c = M[k][i]
                if c == 0:
                    continue
                terms.append(av[i] if c == 1 else f"mul({hx(c)}, {av[i]})")
            if len(terms) == 1 and terms[0] == av[k] and M[k][k] == 1:
                cs.append(av[k])
            elif len(terms) == 1 and terms[0].startswith("mul("):
                i = next(i for i in range(self.d) if M[k][i])
                cs.append(f"mulmod({av[i]}, {hx(M[k][i])}, {hx(self.P)})")
            else:
                cs.append(f"mod({fold('add', terms)}, {hx(self.P)})")
        r = self.fresh("r")
        return la + [f"let {r} := {self.pack(cs)}"], r

    def norm0(self, a, b):
        la, av = self._unpack(a, "a")
        lb_, bv = self._unpack(b, "b")
        lines, exprs = self._coeff_exprs(av, bv, [0])
        g = self.fresh("g")
        return la + lb_ + lines + [f"let {g} := {exprs[0]}"], g

    def challenge(self, st):
        """Extension challenge from the transcript state (see fields.challenge)."""
        d, lb = self.d, self.lb
        chunk = 64 if lb == 32 else 128
        per = 256 // chunk
        lines = []
        h1 = None
        if d > per:
            h1 = self.fresh("h")
            lines += [f"mstore(0, {st})", f"let {h1} := keccak256(0, 32)"]
        cs = []
        for i in range(d):
            src = st if i < per else h1
            j = i % per
            part = src if j == 0 else f"shr({chunk * j}, {src})"
            cs.append(f"mod(and({part}, {hx(2**chunk - 1)}), {hx(self.P)})")
        r = self.fresh("r")
        return lines + [f"let {r} := {self.pack(cs)}"], r

    # ---- inversion ----
    def inv_function(self, name, base_inv):
        """function name(a) -> r: a^(p + ... + p^(d-1)) / N(a), N(a) in the base field."""
        body = []
        lf, fv = self.frob("a")
        body += lf
        for _ in range(self.d - 2):
            lm, t = self.mul(fv, "a")
            body += lm
            lf, fv2 = self.frob(t)
            body += lf
            fv = fv2
        ln, g = self.norm0("a", fv)
        body += ln
        gi = self.fresh("gi")
        body.append(f"let {gi} := {base_inv}({g})")
        lmb, r = self.mul_base(fv, gi)
        body += lmb
        body.append(f"r := {r}")
        return f"function {name}(a) -> r {{\n" + indent(body, 1) + "\n}"

    def inv(self, a, modexp=False):
        if modexp:
            self.functions["e_inv_mx"] = self.inv_function("e_inv_mx", "b_inv_mx")
            self.functions["b_inv_mx"] = modexp_function("b_inv_mx", self.P)
            fn = "e_inv_mx"
        else:
            self.functions["e_inv"] = self.inv_function("e_inv", "b_inv")
            self.functions["b_inv"] = fermat_function("b_inv", self.P)
            fn = "e_inv"
        r = self.fresh("r")
        return [f"let {r} := {fn}({a})"], r

    # ---- leaf of 16 base-field elements ----
    def leaf_checks(self, off):
        words = 16 * self.f.base_bytes // 32
        lanes = 32 // self.f.base_bytes
        conds = []
        if self.lb == 32:
            high = sum(0x80000000 << (256 - 32 * (i + 1)) for i in range(lanes))
            low = sum(0x7FFFFFFF << (256 - 32 * (i + 1)) for i in range(lanes))
            bias = sum((2**31 - self.P) << (256 - 32 * (i + 1)) for i in range(lanes))
            for w in range(words):
                x = f"calldataload(add({off}, {32 * w}))" if w else f"calldataload({off})"
                v = self.fresh("w")
                conds.append((v, x, self.bad(v, high=high, low=low, bias=bias)))
        else:
            for w in range(words):
                x = f"calldataload(add({off}, {32 * w}))" if w else f"calldataload({off})"
                v = self.fresh("w")
                conds.append((v, x, fold("or", [f"gt({self.lane(v, i)}, {hx(self.P - 1)})" for i in range(lanes)])))
        lines = [f"let {v} := {x}" for v, x, _ in conds]
        lines.append(f"if {fold('or', [c for _, _, c in conds])} {{ revert(0, 0) }}")
        return lines


# --------------------------------------------------------------------------
# Large prime fields


class Prime(Emit):
    def __init__(self, f: PrimeField):
        super().__init__(f)
        self.P = f.p
        self.shift = 256 - 8 * f.elem_bytes

    def _read(self, off):
        return f"shr({self.shift}, calldataload({off}))" if self.shift else f"calldataload({off})"

    def load(self, off, check=True):
        x = self.fresh("x")
        lines = [f"let {x} := {self._read(off)}"]
        if check:
            lines.append(f"if gt({x}, {hx(self.P - 1)}) {{ revert(0, 0) }}")
        return lines, x

    def load_base(self, off):
        return self.load(off)

    def add(self, a, b):
        r = self.fresh("r")
        return [f"let {r} := addmod({a}, {b}, {hx(self.P)})"], r

    def sub(self, a, b):
        r = self.fresh("r")
        return [f"let {r} := addmod({a}, sub({hx(self.P)}, {b}), {hx(self.P)})"], r

    def mul(self, a, b):
        r = self.fresh("r")
        return [f"let {r} := mulmod({a}, {b}, {hx(self.P)})"], r

    mul_base = mul

    def challenge(self, st):
        r = self.fresh("r")
        return [f"let {r} := mod({st}, {hx(self.P)})"], r

    def inv(self, a, modexp=False):
        if modexp:
            self.functions["b_inv_mx"] = modexp_function("b_inv_mx", self.P)
            fn = "b_inv_mx"
        else:
            self.functions["b_inv"] = fermat_function("b_inv", self.P)
            fn = "b_inv"
        r = self.fresh("r")
        return [f"let {r} := {fn}({a})"], r

    def leaf_checks(self, off):
        eb = self.f.elem_bytes
        conds = [f"gt({self._read(f'add({off}, {eb * i})' if i else off)}, {hx(self.P - 1)})" for i in range(16)]
        return [f"if {fold('or', conds)} {{ revert(0, 0) }}"]


# --------------------------------------------------------------------------
# GF(2^128), x^128 + x^7 + x^2 + x + 1

M128 = 2**128 - 1


class Binary(Emit):
    # Interleaved masks: bits of residue r mod 5. Each sparse operand has at
    # most 26 set bits, so in a product of two of them every output position
    # of one residue class receives fewer than 32 = 2^5 terms, and the carries
    # of one position never reach the next position of the same class.
    IN = [sum(1 << k for k in range(128) if k % 5 == r) for r in range(5)]
    OUTM = [sum(1 << k for k in range(255) if k % 5 == r) for r in range(5)]

    def load(self, off, check=True):
        x = self.fresh("x")
        return [f"let {x} := shr(128, calldataload({off}))"], x

    load_base = load

    def add(self, a, b):
        r = self.fresh("r")
        return [f"let {r} := xor({a}, {b})"], r

    sub = add

    def clmul_lines(self, a, b):
        av = [self.fresh("a") for _ in range(5)]
        bv = [self.fresh("b") for _ in range(5)]
        lines = [f"let {av[r]} := and({a}, {hx(self.IN[r])})" for r in range(5)]
        lines += [f"let {bv[r]} := and({b}, {hx(self.IN[r])})" for r in range(5)]
        parts = []
        for t in range(5):
            prods = [f"mul({av[r]}, {bv[(t - r) % 5]})" for r in range(5)]
            parts.append(f"and({fold('xor', prods)}, {hx(self.OUTM[t])})")
        z = self.fresh("z")
        lines.append(f"let {z} := {fold('or', parts)}")
        return lines, z

    def reduce_lines(self, z):
        h, t, t2, r = self.fresh("h"), self.fresh("t"), self.fresh("t"), self.fresh("r")
        return [
            f"let {h} := shr(128, {z})",
            f"let {t} := xor(xor({h}, shl(1, {h})), xor(shl(2, {h}), shl(7, {h})))",
            f"let {t2} := shr(128, {t})",
            f"let {r} := xor(xor(and({z}, {hx(M128)}), and({t}, {hx(M128)})), "
            f"xor(xor({t2}, shl(1, {t2})), xor(shl(2, {t2}), shl(7, {t2}))))",
        ], r

    def mul(self, a, b):
        if "g_mul" not in self.functions:
            l1, z = self.clmul_lines("x", "y")
            l2, r = self.reduce_lines(z)
            self.functions["g_mul"] = "function g_mul(x, y) -> r {\n" + indent(l1 + l2 + [f"r := {r}"], 1) + "\n}"
        r = self.fresh("r")
        return [f"let {r} := g_mul({a}, {b})"], r

    mul_base = mul

    def square_lines(self, a):
        # Spread the 128 bits of a over 256 (bit i -> bit 2i), then reduce.
        x = self.fresh("x")
        lines = [f"let {x} := {a}"]
        for s in (64, 32, 16, 8, 4, 2, 1):
            m = sum(((1 << s) - 1) << k for k in range(0, 256, 2 * s))
            lines.append(f"{x} := and(or({x}, shl({s}, {x})), {hx(m)})")
        l2, r = self.reduce_lines(x)
        return lines + l2, r

    def challenge(self, st):
        r = self.fresh("r")
        return [f"let {r} := and({st}, {hx(M128)})"], r

    def inv(self, a, modexp=False):
        assert not modexp
        self.mul("x", "y")  # registers g_mul
        ls, rs = self.square_lines("x")
        self.functions["g_sq"] = "function g_sq(x) -> r {\n" + indent(ls + [f"r := {rs}"], 1) + "\n}"
        # Itoh-Tsujii: b_k = a^(2^k - 1); b_{j+k} = b_j^(2^k) * b_k.
        # Chain 1,2,3,6,7,14,15,30,31,62,63,126,127; a^-1 = b_127^2.
        body = ["let b := a"]
        k = 1
        for step in (1, 1, 3, 1, 7, 1, 15, 1, 31, 1, 63, 1):
            # b_{k+step} = b_k^(2^step) * b_step  where b_step is b_k (step == k) or a (step == 1)
            if step == 1:
                body += ["b := g_mul(g_sq(b), a)"]
            else:
                assert step == k
                body += ["{", "    let c := b",
                         f"    for {{ let i := 0 }} lt(i, {step}) {{ i := add(i, 1) }} {{ c := g_sq(c) }}",
                         "    b := g_mul(c, b)", "}"]
            k += step
        assert k == 127
        body.append("r := g_sq(b)")
        self.functions["g_inv"] = "function g_inv(a) -> r {\n" + indent(body, 1) + "\n}"
        r = self.fresh("r")
        return [f"let {r} := g_inv({a})"], r

    def leaf_checks(self, off):
        return []  # every 16-byte string is a canonical element


# --------------------------------------------------------------------------
# Shared pieces


def indent(lines, n):
    pad = "    " * n
    return "\n".join(pad + ln if ln else ln for ln in "\n".join(lines).split("\n"))


def window_ops(e: int, w: int):
    """Left-to-right sliding-window exponentiation: (table, ops)."""
    bits = bin(e)[2:]
    ops, i, first = [], 0, True
    used = set()
    while i < len(bits):
        if bits[i] == "0":
            ops.append(("sq",))
            i += 1
            continue
        j = min(i + w, len(bits))
        while bits[j - 1] == "0":
            j -= 1
        val = int(bits[i:j], 2)
        used.add(val)
        if first:
            ops.append(("set", val))
            first = False
        else:
            ops += [("sq",)] * (j - i)
            ops.append(("mul", val))
        i = j
    return used, ops


def chain_cost(e, w):
    used, ops = window_ops(e, w)
    table = (max(used) // 2) + (1 if max(used) > 1 else 0)
    return table + sum(1 for o in ops if o[0] != "set"), used, ops


def fermat_function(name, P):
    """Unrolled a^(P-2) with MULMOD, window size chosen for fewest products."""
    e = P - 2
    w = min(range(1, 7), key=lambda w: chain_cost(e, w)[0])
    _, used, ops = chain_cost(e, w)
    top = max(used)
    body = ["let x1 := a"]
    if top > 1:
        body.append(f"let x2 := mulmod(a, a, {hx(P)})")
        for k in range(3, top + 1, 2):
            body.append(f"let x{k} := mulmod(x{k - 2}, x2, {hx(P)})")
    for o in ops:
        if o[0] == "set":
            body.append(f"r := x{o[1]}")
        elif o[0] == "sq":
            body.append(f"r := mulmod(r, r, {hx(P)})")
        else:
            body.append(f"r := mulmod(r, x{o[1]}, {hx(P)})")
    return f"function {name}(a) -> r {{\n" + indent(body, 1) + "\n}"


def modexp_function(name, P):
    """a^(P-2) through the MODEXP precompile (0x05), 32-byte operands."""
    body = [
        "mstore(0x80, 0x20)", "mstore(0xa0, 0x20)", "mstore(0xc0, 0x20)",
        "mstore(0xe0, a)", f"mstore(0x100, {hx(P - 2)})", f"mstore(0x120, {hx(P)})",
        "if iszero(staticcall(gas(), 0x05, 0x80, 0xc0, 0x80, 0x20)) { revert(0, 0) }",
        "r := mload(0x80)",
    ]
    return f"function {name}(a) -> r {{\n" + indent(body, 1) + "\n}"


def emitter(f):
    if isinstance(f, ExtField):
        return SmallExt(f)
    if isinstance(f, PrimeField):
        return Prime(f)
    return Binary(f)


def block(lines, assign):
    return ["{"] + ["    " + ln for ln in "\n".join(lines).split("\n")] + [f"    {assign}", "}"]


def loop(body, toggle, extra_init=()):
    return (list(extra_init)
            + ["for { let i := 0 } lt(i, n) { i := add(i, 1) } {"]
            + ["    " + ln for ln in "\n".join(body).split("\n")]
            + [f"    off := xor(off, {hx(toggle)})", "}"])


def field_kernel(e, L, kid, name):
    """The body of one `case` for field emitter e."""
    f = e.f
    eb = f.elem_bytes
    out = []
    ret = ["mstore(0, x)", "mstore(32, off)", "return(0, 64)"]

    def init_xy():
        lx, x0 = e.load(hx(L.A))
        ly, y0 = e.load(hx(L.Y))
        return lx + ly + [f"let x := {x0}", f"let y := {y0}"]

    if name == "empty":
        out += [f"let x := 0", f"let off := {hx(L.RING)}"]
        out += loop([], L.TOG_RING)
        return out + ret
    if name in ("add", "mul"):
        out += init_xy() + [f"let off := {hx(L.RING)}"]
        body = []
        op = e.add if name == "add" else e.mul
        for u in range(UNROLL):
            if u % 2 == 0:
                lines, r = op("x", "y")
                body += block(lines, f"x := {r}")
            else:
                lines, r = op("y", "x")
                body += block(lines, f"y := {r}")
        out += loop(body, L.TOG_RING)
        return out + ["x := xor(x, y)"] + ret
    if name == "mul_base":
        lx, x0 = e.load(hx(L.A))
        ls, s0 = e.load_base(hx(L.S))
        out += lx + ls + [f"let x := {x0}", f"let s := {s0}", f"let off := {hx(L.RING)}"]
        body = []
        for u in range(UNROLL):
            lines, r = e.mul_base("x", "s")
            body += block(lines, f"x := {r}")
        out += loop(body, L.TOG_RING)
        return out + ret
    if name in ("inv", "inv_modexp"):
        lx, x0 = e.load(hx(L.A))
        out += lx + [f"let x := {x0}", f"let off := {hx(L.RING)}"]
        lines, r = e.inv("x", modexp=(name == "inv_modexp"))
        out += loop(block(lines, f"x := {r}"), L.TOG_RING)
        return out + ret
    if name in ("load_nocheck", "load", "add_cd", "mul_cd"):
        if name in ("add_cd", "mul_cd"):
            lx, x0 = e.load(hx(L.A))
            out += lx + [f"let x := {x0}"]
        else:
            out += ["let x := 0"]
        out += [f"let off := {hx(L.RING)}"]
        body = []
        for u in range(UNROLL):
            o = f"add(off, {hx(u * eb)})" if u else "off"
            ll, v = e.load(o, check=(name != "load_nocheck"))
            if name in ("load", "load_nocheck"):
                body += block(ll, f"x := xor(x, {v})")
            else:
                lo, r = (e.add if name == "add_cd" else e.mul)("x", v)
                body += block(ll + lo, f"x := {r}")
        out += loop(body, L.TOG_RING)
        return out + ret
    if name in ("sumcheck2", "sumcheck3"):
        ns = 2 if name == "sumcheck2" else 3
        lc, c0 = e.load(hx(L.A))
        out += lc + [f"let x := {c0}", f"let st := calldataload({hx(L.ST)})", f"let off := {hx(L.SC)}"]
        body = []
        cs = []
        for j in range(ns):
            o = f"add(off, {hx(j * eb)})" if j else "off"
            ll, v = e.load(o)
            body += ll
            cs.append(v)
        # c1 = claim - 2 c0 - c2 (- c3): h(0) + h(1) = claim is then implied.
        t = "x"
        for v in [cs[0], cs[0]] + cs[1:]:
            ls, t = e.sub(t, v)
            body += ls
        body += ["mstore(0, st)", f"calldatacopy(32, off, {ns * eb})", f"st := keccak256(0, {32 + ns * eb})"]
        lr, r = e.challenge("st")
        body += lr
        coeffs = [cs[0], t] + cs[1:]   # c0, c1, c2[, c3]
        h = coeffs[-1]
        for c in reversed(coeffs[:-1]):
            lm, h = e.mul(h, r)
            la, h = e.add(h, c)
            body += lm + la
        body.append(f"x := {h}")
        out += loop(["{"] + ["    " + ln for ln in "\n".join(body).split("\n")] + ["}"], L.TOG_SC)
        return out + ["mstore(0, x)", "mstore(32, st)", "return(0, 64)"]
    if name == "leaf16":
        bb = f.base_bytes
        out += ["let x := 0", f"let off := {hx(L.LF)}"]
        body = e.leaf_checks("off") + [f"calldatacopy(0, off, {16 * bb})", f"x := xor(x, keccak256(0, {16 * bb}))"]
        out += loop(["{"] + ["    " + ln for ln in "\n".join(body).split("\n")] + ["}"], L.TOG_LF)
        return out + ret
    raise ValueError(name)


def yul_object(objname, cases, functions, comment):
    lines = [f"/// {ln}" if ln else "///" for ln in comment.split("\n")]
    lines += [f'object "{objname}" {{',
              '    code { datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }',
              '    object "runtime" {', "        code {",
              "            mstore(0x40, memoryguard(0x400))",
              "            let n := and(shr(216, calldataload(0)), 0xffffffff)",
              "            switch shr(248, calldataload(0))"]
    for kid, name, body in cases:
        lines.append(f"            case {kid} {{ // {name}")
        lines.append(indent(body, 4))
        lines.append("            }")
    lines.append("            default { revert(0, 0) }")
    for fn in functions:
        lines.append(indent([fn], 3))
    lines += ["        }", "    }", "}", ""]
    return "\n".join(lines)


def field_source(f) -> str:
    e = emitter(f)
    L = Layout(f)
    cases = [(kid, name, field_kernel(e, L, kid, name)) for kid, name, _u, _ in kernels_for(f)]
    comment = (f"Experiment 02 field kernels: {f.label} ({f.source}).\n"
               f"Generated by gen_kernels.py; do not edit. {f.elem_bytes}-byte elements.")
    return yul_object(f"Kernels_{f.name}", cases, list(e.functions.values()), comment)


def merkle_source() -> str:
    """Keccak-256 Merkle steps. Calldata: the leaf digest at byte 32, the
    position index at 64, and the sibling digests from 96 (one per 2-to-1
    step, three per 4-to-1 step)."""
    tog2 = 96 ^ (96 + 32)
    tog4 = 96 ^ (96 + 96)
    empty = ["let x := calldataload(32)", "let idx := calldataload(64)", "let off := 96"] + loop([], tog2)
    empty += ["mstore(0, x)", "mstore(32, idx)", "return(0, 64)"]
    m2 = ["let x := calldataload(32)", "let idx := calldataload(64)", "let off := 96"] + loop([
        "{",
        "    let b := and(idx, 1)",
        "    idx := shr(1, idx)",
        "    mstore(shl(5, b), x)",
        "    mstore(shl(5, xor(b, 1)), calldataload(off))",
        "    x := keccak256(0, 64)",
        "}"], tog2) + ["mstore(0, x)", "mstore(32, idx)", "return(0, 64)"]
    m4 = ["let x := calldataload(32)", "let idx := calldataload(64)", "let off := 96"] + loop([
        "{",
        "    let o := shl(5, and(idx, 3))",
        "    idx := shr(2, idx)",
        "    calldatacopy(0, off, o)",
        "    mstore(o, x)",
        "    calldatacopy(add(o, 32), add(off, o), sub(96, o))",
        "    x := keccak256(0, 128)",
        "}"], tog4) + ["mstore(0, x)", "mstore(32, idx)", "return(0, 64)"]
    cases = [(0, "empty", empty), (1, "merkle2", m2), (2, "merkle4", m4)]
    comment = ("Experiment 02 Merkle kernels: one Keccak-256 Merkle step per iteration, 32-byte digests.\n"
               "The position bits come from an index word; ordering is branchless, so gas does not depend on them.\n"
               "Generated by gen_kernels.py; do not edit.")
    return yul_object("Kernels_merkle", cases, [], comment)


def sources() -> dict:
    out = {f"{f.name}.yul": field_source(f) for f in FIELDS}
    out["merkle.yul"] = merkle_source()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    os.makedirs(OUT, exist_ok=True)
    stale = []
    for name, src in sources().items():
        path = os.path.join(OUT, name)
        if args.check:
            try:
                with open(path) as fh:
                    if fh.read() != src:
                        stale.append(name)
            except FileNotFoundError:
                stale.append(name)
        else:
            with open(path, "w") as fh:
                fh.write(src)
    if stale:
        print("stale kernels: " + ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
