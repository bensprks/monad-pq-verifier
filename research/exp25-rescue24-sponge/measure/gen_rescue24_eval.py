#!/usr/bin/env python3
"""Deployable constraint evaluator for `Rescue24WithdrawAir` (airs_exp25.rs).

    python3 -I gen_rescue24_eval.py IN.sol OUT.sol NEW_CONTRACT_NAME K LOG_N
    python3 -I gen_rescue24_eval.py --selftest

Replaces the generated `_evalConstraints` of IN.sol with a compact wide-layout evaluator
for RESCUE(p, 24, 8) true capacity-8 sponge (no feed-forward carry columns).
"""
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
C = json.load(open(os.path.join(HERE, "..", "rescue", "rescue24.json")))
P = C["p"]
R_INV = 0x3F010000
assert (R_INV * pow(2, 32, P)) % P == 1
MDS, MI, RC = C["mds"], C["mds_inv"], C["rc"]
T, D, ROUNDS, LIMB, DEPTH = 24, 8, 8, 30, 32
DOMAIN_LEAF, DOMAIN_NODE, DOMAIN_NH, DOMAIN_PK = 1, 2, 3, 4
SLOTS_USED = 4 + DEPTH
TWO_ADIC = [
    0x1, 0x7F000000, 0x7E010002, 0x6832FE4A, 0x8DBD69C, 0xA28F031, 0x5C4A5B99, 0x29B75A80,
    0x17668B8A, 0x27AD539B, 0x334D48C7, 0x7744959C, 0x768FC6FA, 0x303964B2, 0x3E687D4D,
    0x45A60E61, 0x6E2F4D7A, 0x163BD499, 0x6C4A8A45, 0x143EF899, 0x514DDCAD, 0x484EF19B,
    0x205D63C3, 0x68E7DD49, 0x6AC49F88,
]
assert all(TWO_ADIC[b] ** 2 % P == TWO_ADIC[b - 1] for b in range(1, 25))
DV = [[sum(MI[a][b] * RC[2 * r + 1][b] for b in range(T)) % P for a in range(T)] for r in range(ROUNDS)]


def inv(x):
    return pow(x, P - 2, P)


def coeffs(col):
    p = len(col)
    g_inv, p_inv = inv(TWO_ADIC[p.bit_length() - 1]), inv(p)
    return [sum(v * pow(g_inv, j * e, P) for j, v in enumerate(col)) * p_inv % P for e in range(p)]


class Lay:
    def __init__(self, k, log_n):
        self.k, self.r, self.log_n = k, ROUNDS // k, log_n
        n = 1 << log_n
        assert n >= SLOTS_USED * self.r
        end = lambda s: s * self.r + self.r - 1  # noqa: E731
        self.onehot = [end(0), end(1), end(2), LIMB - 1, end(4 + DEPTH - 1)]
        self.XK = T * k
        self.BIT = T * (k + 1)
        self.G = self.BIT + 1
        self.H = self.G + D
        self.BRW = self.H + D
        self.RAB, self.RAA, self.RBB, self.RBA = self.BRW + 1, self.BRW + 2, self.BRW + 3, self.BRW + 4
        self.width = self.RBA + 1
        r = self.r
        self.c0 = [[coeffs([RC[2 * (j * k + i)][a] for j in range(r)]) for a in range(T)] for i in range(k)]
        self.d = [[coeffs([DV[j * k + i][a] for j in range(r)]) for a in range(T)] for i in range(k)]
        self.last = coeffs([int(j == r - 1) for j in range(r)])
        self.slot_start = coeffs([int(j == 0) for j in range(r)])


# ---------------------------------------------------------------- KoalaBear^5 = F[X]/(X^5 + X^2 - 1)
def e_add(a, b):
    return [(x + y) % P for x, y in zip(a, b)]


def e_sub(a, b):
    return [(x - y) % P for x, y in zip(a, b)]


def e_mul(a, b):
    c = [0] * 9
    for i in range(5):
        for j in range(5):
            c[i + j] += a[i] * b[j]
    for t in range(8, 4, -1):
        c[t - 5] += c[t]
        c[t - 3] -= c[t]
        c[t] = 0
    return [x % P for x in c[:5]]


def e_base(v):
    return [v % P, 0, 0, 0, 0]


def e_scale(a, s):
    return [x * s % P for x in a]


def e_pow(a, n):
    out = e_base(1)
    for _ in range(n):
        out = e_mul(out, a)
    return out


def e_powbig(a, n):
    out, base = e_base(1), a
    while n:
        if n & 1:
            out = e_mul(out, base)
        base = e_mul(base, base)
        n >>= 1
    return out


def e_inv(a):
    return e_powbig(a, P ** 5 - 2)


def horner(cs, y):
    acc = e_base(0)
    for c in reversed(cs):
        acc = e_add(e_mul(acc, y), e_base(c))
    return acc


def direct_fold(L, loc, nxt, pv, zeta, alpha, sel):
    """Exact constraint order of airs_exp25.rs."""
    k, r = L.k, L.r
    y = e_pow(zeta, (1 << L.log_n) // r)
    one = e_base(1)
    per_last = horner(L.last, y) if r > 1 else one
    per_slot_start = horner(L.slot_start, y) if r > 1 else one
    onehots = [horner(coeffs([int(i == row) for i in range(1 << L.log_n)]), zeta) for row in L.onehot]
    e1, e2, e3, r29, root = onehots
    cons = []
    for i in range(k):
        for a in range(T):
            lhs = horner(L.c0[i][a], y) if r > 1 else e_base(RC[2 * i][a])
            for b in range(T):
                lhs = e_add(lhs, e_scale(e_pow(loc[T * i + b], 3), MDS[a][b]))
            z = e_sub(e_base(0), horner(L.d[i][a], y) if r > 1 else e_base(DV[i][a]))
            for b in range(T):
                z = e_add(z, e_scale(loc[T * (i + 1) + b], MI[a][b]))
            cons.append(e_sub(lhs, e_pow(z, 3)))
    xk = lambda j: loc[L.XK + j]  # noqa: E731
    nx = lambda j: nxt[j]  # noqa: E731
    nbit = nxt[L.BIT]
    chain = e_sub(e_sub(per_last, e1), e2)
    for j in range(D):
        wire = e_add(e_mul(e_sub(one, nbit), e_sub(nx(j), xk(j))), e_mul(nbit, e_sub(nx(D + j), xk(j))))
        inner = e_mul(e_sub(one, per_last), e_sub(nx(j), xk(j))) if r > 1 else e_base(0)
        cons.append(e_mul(sel["transition"], e_add(inner, e_mul(chain, wire))))
    if r > 1:
        for j in range(D, T):
            cons.append(e_mul(e_sub(one, per_last), e_sub(nx(j), xk(j))))
    for j in range(2 * D + 1, T):
        cons.append(e_mul(per_slot_start, loc[j]))
    path_prev = e_sub(e_sub(e_sub(per_last, e1), e2), e3)
    cons.append(e_mul(sel["transition"], e_mul(path_prev, e_sub(nx(2 * D), e_base(DOMAIN_NODE)))))
    for c in (L.BIT, L.BRW, L.RAB, L.RBB):
        cons.append(e_mul(loc[c], e_sub(loc[c], one)))
    for c in list(range(L.G, L.G + 2 * D)) + [L.BRW]:
        cons.append(e_sub(nxt[c], loc[c]))
    f = sel["first_row"]
    tau = [1, 0, 0, 0, 0, 0, 0, 0]
    cons += [e_mul(f, e_sub(loc[j], loc[L.G + j])) for j in range(D)]
    cons += [e_mul(f, e_sub(loc[D + j], e_base(tau[j]))) for j in range(D)]
    cons += [e_mul(f, e_sub(loc[2 * D], e_base(DOMAIN_NH)))]
    cons += [e_mul(f, e_sub(loc[L.RAA], loc[L.RAB])), e_mul(f, e_sub(loc[L.RBA], loc[L.RBB]))]
    t = sel["transition"]
    cons += [
        e_mul(t, e_sub(e_sub(nxt[L.RAA], e_scale(loc[L.RAA], 2)), nxt[L.RAB])),
        e_mul(t, e_sub(e_sub(nxt[L.RBA], e_scale(loc[L.RBA], 2)), nxt[L.RBB])),
    ]
    h = lambda j: loc[L.H + j]  # noqa: E731
    brw = loc[L.BRW]
    vplo = e_add(e_sub(h(0), e_base(pv[24])), e_scale(brw, 1 << LIMB))
    vphi = e_sub(e_sub(h(1), e_base(pv[25])), brw)
    cons += [e_mul(e1, e_sub(xk(j), e_base(pv[D + j]))) for j in range(D)]
    cons += [e_mul(e1, e_sub(nx(D), vplo)), e_mul(e1, e_sub(nx(D + 1), vphi))]
    cons += [e_mul(e1, e_sub(nx(D + 2 + j), h(2 + j))) for j in range(6)]
    cons += [e_mul(e1, e_sub(nx(2 * D), e_base(DOMAIN_LEAF)))]
    cons += [e_mul(e2, e_sub(xk(j), e_base(pv[2 * D + j]))) for j in range(D)]
    cons += [e_mul(e2, e_sub(nx(j), loc[L.G + j])) for j in range(D)]
    cons += [e_mul(e2, e_sub(nx(2 * D), e_base(DOMAIN_PK)))]
    cons += [e_mul(e3, nbit)] + [e_mul(e3, e_sub(nx(D + j), h(j))) for j in range(D)]
    cons += [e_mul(e3, e_sub(nx(2 * D), e_base(DOMAIN_LEAF)))]
    cons += [e_mul(r29, e_sub(loc[L.RAA], vplo)), e_mul(r29, e_sub(loc[L.RBA], vphi))]
    cons += [e_mul(root, e_sub(xk(j), e_base(pv[j]))) for j in range(D)]
    acc = e_base(0)
    for c in cons:
        acc = e_add(e_mul(acc, alpha), c)
    return acc, len(cons)


def blocked_fold(L, loc, nxt, pv, zeta, alpha, sel):
    k, r = L.k, L.r
    n = 1 << L.log_n
    y = e_pow(zeta, n // r)
    ys = [e_base(1)] + [e_pow(y, e) for e in range(1, r)]
    one, zero = e_base(1), e_base(0)
    last = one
    slot_start = one
    if r > 1:
        last = e_base(L.last[0])
        slot_start = e_base(L.slot_start[0])
        for e in range(1, r):
            last = e_add(last, e_scale(ys[e], L.last[e]))
            slot_start = e_add(slot_start, e_scale(ys[e], L.slot_start[e]))
    zh = e_sub(e_pow(zeta, n), one)
    sels = []
    for row in L.onehot:
        g = pow(TWO_ADIC[L.log_n], row, P)
        sels.append(e_scale(e_mul(e_inv(e_sub(zeta, e_base(g))), zh), g * inv(n) % P))
    e1, e2, e3, r29, root = sels
    a2 = e_mul(alpha, alpha)
    a4 = e_mul(a2, a2)
    a7 = e_mul(e_mul(a4, a2), alpha)
    a8 = e_mul(a4, a4)
    a10 = e_mul(a8, a2)
    a16 = e_mul(a8, a8)
    a17 = e_mul(a16, alpha)
    a19 = e_mul(a17, a2)
    mont = lambda v: [x * 2**32 % P for x in v]  # noqa: E731
    acc = zero
    for i in range(k):
        for a in range(T):
            lhs = e_base(L.c0[i][a][0] if r > 1 else RC[2 * i][a])
            for b in range(T):
                lhs = e_add(lhs, e_scale(e_pow(loc[T * i + b], 3), MDS[a][b]))
            for e in range(1, r):
                lhs = e_add(lhs, e_scale(ys[e], L.c0[i][a][e]))
            z = e_base((P - (L.d[i][a][0] if r > 1 else DV[i][a])) % P)
            for b in range(T):
                z = e_add(z, e_scale(mont(loc[T * (i + 1) + b]), MI[a][b] * R_INV % P))
            for e in range(1, r):
                z = e_add(z, e_scale(ys[e], (P - L.d[i][a][e]) % P))
            acc = e_add(e_mul(acc, alpha), e_sub(lhs, e_pow(z, 3)))
    chain = e_sub(e_sub(last, e1), e2)
    nbit = nxt[L.BIT]
    hd, he = zero, zero
    for j in range(D):
        hd = e_add(e_mul(hd, alpha), e_sub(nxt[j], loc[L.XK + j]))
        he = e_add(e_mul(he, alpha), e_sub(nxt[D + j], nxt[j]))
    s1 = e_add(e_sub(one, last), chain) if r > 1 else chain
    acc = e_add(e_mul(acc, a8), e_mul(sel["transition"], e_add(e_mul(s1, hd), e_mul(e_mul(chain, nbit), he))))
    if r > 1:
        h2 = zero
        for j in range(D, T):
            h2 = e_add(e_mul(h2, alpha), e_sub(nxt[j], loc[L.XK + j]))
        acc = e_add(e_mul(acc, a16), e_mul(e_sub(one, last), h2))
    hcap = zero
    for j in range(2 * D + 1, T):
        hcap = e_add(e_mul(hcap, alpha), loc[j])
    acc = e_add(e_mul(acc, a7), e_mul(slot_start, hcap))
    path_prev = e_sub(chain, e3)
    acc = e_add(e_mul(acc, alpha), e_mul(sel["transition"], e_mul(path_prev, e_sub(nxt[2 * D], e_base(DOMAIN_NODE)))))
    for c in (L.BIT, L.BRW, L.RAB, L.RBB):
        acc = e_add(e_mul(acc, alpha), e_mul(loc[c], e_sub(loc[c], one)))
    for c in list(range(L.G, L.G + 2 * D)) + [L.BRW]:
        acc = e_add(e_mul(acc, alpha), e_sub(nxt[c], loc[c]))
    h = zero
    for j in range(D):
        h = e_add(e_mul(h, alpha), e_sub(loc[j], loc[L.G + j]))
    h = e_add(e_mul(h, alpha), e_sub(loc[D], one))
    for j in range(D + 1, 2 * D):
        h = e_add(e_mul(h, alpha), loc[j])
    h = e_add(e_mul(h, alpha), e_sub(loc[2 * D], e_base(DOMAIN_NH)))
    h = e_add(e_mul(h, alpha), e_sub(loc[L.RAA], loc[L.RAB]))
    h = e_add(e_mul(h, alpha), e_sub(loc[L.RBA], loc[L.RBB]))
    acc = e_add(e_mul(acc, a19), e_mul(sel["first_row"], h))
    t1 = e_sub(e_sub(nxt[L.RAA], e_add(loc[L.RAA], loc[L.RAA])), nxt[L.RAB])
    t2 = e_sub(e_sub(nxt[L.RBA], e_add(loc[L.RBA], loc[L.RBA])), nxt[L.RBB])
    acc = e_add(e_mul(acc, a2), e_mul(sel["transition"], e_add(e_mul(t1, alpha), t2)))
    brw = loc[L.BRW]
    vplo = e_add(e_sub(loc[L.H], e_base(pv[24])), e_scale(brw, 1 << LIMB))
    vphi = e_sub(e_sub(loc[L.H + 1], e_base(pv[25])), brw)
    h = zero
    for j in range(D):
        h = e_add(e_mul(h, alpha), e_sub(loc[L.XK + j], e_base(pv[D + j])))
    h = e_add(e_mul(h, alpha), e_sub(nxt[D], vplo))
    h = e_add(e_mul(h, alpha), e_sub(nxt[D + 1], vphi))
    for j in range(6):
        h = e_add(e_mul(h, alpha), e_sub(nxt[D + 2 + j], loc[L.H + 2 + j]))
    h = e_add(e_mul(h, alpha), e_sub(nxt[2 * D], e_base(DOMAIN_LEAF)))
    acc = e_add(e_mul(acc, a17), e_mul(e1, h))
    h = zero
    for j in range(D):
        h = e_add(e_mul(h, alpha), e_sub(loc[L.XK + j], e_base(pv[2 * D + j])))
    for j in range(D):
        h = e_add(e_mul(h, alpha), e_sub(nxt[j], loc[L.G + j]))
    h = e_add(e_mul(h, alpha), e_sub(nxt[2 * D], e_base(DOMAIN_PK)))
    acc = e_add(e_mul(acc, a17), e_mul(e2, h))
    h = nbit
    for j in range(D):
        h = e_add(e_mul(h, alpha), e_sub(nxt[D + j], loc[L.H + j]))
    h = e_add(e_mul(h, alpha), e_sub(nxt[2 * D], e_base(DOMAIN_LEAF)))
    acc = e_add(e_mul(acc, a10), e_mul(e3, h))
    h = e_add(e_mul(e_sub(loc[L.RAA], vplo), alpha), e_sub(loc[L.RBA], vphi))
    acc = e_add(e_mul(acc, a2), e_mul(r29, h))
    h = zero
    for j in range(D):
        h = e_add(e_mul(h, alpha), e_sub(loc[L.XK + j], e_base(pv[j])))
    return e_add(e_mul(acc, a8), e_mul(root, h))


def selftest():
    rng = random.Random(25)
    rnd = lambda: [rng.randrange(P) for _ in range(5)]  # noqa: E731
    for k, log_n in ((1, 9), (2, 8), (4, 7), (8, 6)):
        L = Lay(k, log_n)
        loc = [rnd() for _ in range(L.width)]
        nxt = [rnd() for _ in range(L.width)]
        pv = [rng.randrange(P) for _ in range(26)]
        zeta, alpha = rnd(), rnd()
        sel = {"first_row": rnd(), "last_row": rnd(), "transition": rnd()}
        want, ncons = direct_fold(L, loc, nxt, pv, zeta, alpha, sel)
        got = blocked_fold(L, loc, nxt, pv, zeta, alpha, sel)
        assert want == got, f"k={k}: blocked fold differs"
        print(f"k={k}: width={L.width}, {ncons} constraints, blocked fold matches")


# ---------------------------------------------------------------- Solidity
SRC, PW, WACC, OUTL, OUTZ, SEL = 0, 1536, 1984, 3520, 4288, 5056
SCRATCH = SEL + 15 * 32
(
    S_LAST, S_START, S_E1, S_E2, S_E3, S_R29, S_ROOT,
    S_A2, S_A7, S_A8, S_A10, S_A16, S_A17, S_A19, _S_PAD,
) = (SEL + 32 * i for i in range(15))
M85, M128 = "0x1fffffffffffffffffffff", "0xffffffffffffffffffffffffffffffff"


def h32(v):
    return f"0x{v:08x}"


def from_wide(w0, w1):
    return (
        f"or(or(or(mod(and({w0}, {M85}), 0x7f000001), shl(48, mod(and(shr(85, {w0}), {M85}), 0x7f000001))), "
        f"shl(96, mod(shr(170, {w0}), 0x7f000001))), or(shl(144, mod(and({w1}, {M128}), 0x7f000001)), "
        f"shl(192, mod(shr(128, {w1}), 0x7f000001))))"
    )


def pack_mat_hex(mat):
    """Pack 24x24 uint32 matrix as 24 rows x 3 big-endian 256-bit words (2304 bytes)."""
    raw = bytearray()
    for a in range(T):
        for b in range(T):
            raw += mat[a][b].to_bytes(4, "big")
    assert len(raw) == T * T * 4
    return raw.hex()


def pack_pc_hex(cs):
    """Pack 24 x r uint32 periodic coefficients (padded to 8 per row -> 1 word/row = 768 bytes)."""
    raw = bytearray()
    for a in range(T):
        row = list(cs[a]) + [0] * (8 - len(cs[a]))
        for v in row:
            raw += v.to_bytes(4, "big")
    assert len(raw) == T * 32
    return raw.hex()


def mv_shared_fn():
    return [
        "    function _mv(uint256 m, bytes memory mat) private pure {",
        '        assembly ("memory-safe") {',
        "            let matPtr := add(mat, 32)",
        "            for { let a := 0 } lt(a, 24) { a := add(a, 1) } {",
        "                let w0 := 0",
        "                let w1 := 0",
        "                let rowPtr := add(matPtr, mul(a, 96))",
        "                for { let c := 0 } lt(c, 3) { c := add(c, 1) } {",
        "                    let packed := mload(add(rowPtr, shl(5, c)))",
        "                    let base := shl(3, c)",
        "                    for { let j := 0 } lt(j, 8) { j := add(j, 1) } {",
        "                        let coeff := and(shr(shl(5, sub(7, j)), packed), 0xffffffff)",
        "                        let srcOff := add(m, shl(6, add(base, j)))",
        "                        w0 := add(w0, mul(mload(srcOff), coeff))",
        "                        w1 := add(w1, mul(mload(add(srcOff, 32)), coeff))",
        "                    }",
        "                }",
        f"                let dstOff := add(m, add({WACC}, shl(6, a)))",
        "                mstore(dstOff, w0)",
        "                mstore(add(dstOff, 32), w1)",
        "            }",
        "        }",
        "    }",
    ]


def pc_shared_fn(r):
    return [
        "    function _pc(uint256 m, bytes memory cs, uint256 dst) private pure {",
        '        assembly ("memory-safe") {',
        "            let csPtr := add(cs, 32)",
        "            for { let a := 0 } lt(a, 24) { a := add(a, 1) } {",
        "                let packed := mload(add(csPtr, shl(5, a)))",
        f"                let waccOff := add(m, add({WACC}, shl(6, a)))",
        "                let w0 := add(mload(waccOff), shr(224, packed))",
        "                let w1 := mload(add(waccOff, 32))",
        f"                for {{ let e := 1 }} lt(e, {r}) {{ e := add(e, 1) }} {{",
        "                    let coeff := and(shr(shl(5, sub(7, e)), packed), 0xffffffff)",
        f"                    let pwOff := add(m, add({PW}, shl(6, sub(e, 1))))",
        "                    w0 := add(w0, mul(mload(pwOff), coeff))",
        "                    w1 := add(w1, mul(mload(add(pwOff, 32)), coeff))",
        "                }",
        f"                mstore(add(m, add(dst, shl(5, a))), {from_wide('w0', 'w1')})",
        "            }",
        "        }",
        "    }",
    ]


def emit(L):
    k, r = L.k, L.r
    lo = []
    A = lo.append
    A("    // Custom evaluator for Rescue24WithdrawAir (gen_rescue24_eval.py): Athena RESCUE(p, 24, 8) true sponge.")
    A("    function _evalConstraints(ConstraintInputs memory io) internal pure override returns (EF5 acc) {")
    A("        uint256 m;")
    A('        assembly ("memory-safe") {')
    A("            m := mload(0x40)")
    A(f"            mstore(0x40, add(m, {SCRATCH}))")
    A("        }")
    A("        _setup(io, m);")
    A("        acc = _rounds(io, m);")
    A("        acc = _links(io, m, acc);")
    A("        acc = _misc(io, m, acc);")
    A("        acc = _specials(io, m, acc);")
    A("    }")
    A("")
    A("    function _ld(uint256 p) private pure returns (EF5 v) {")
    A('        assembly ("memory-safe") {')
    A("            v := mload(p)")
    A("        }")
    A("    }")
    A("")
    A("    function _st(uint256 p, EF5 v) private pure {")
    A('        assembly ("memory-safe") {')
    A("            mstore(p, v)")
    A("        }")
    A("    }")
    A("")
    A("    function _l(ConstraintInputs memory io, uint256 c) private pure returns (EF5) {")
    A("        return KoalaBear5.readCalldataCanonicalLE(io.mainLocal + 20 * c);")
    A("    }")
    A("")
    A("    function _n(ConstraintInputs memory io, uint256 c) private pure returns (EF5) {")
    A("        return KoalaBear5.readCalldataCanonicalLE(io.mainNext + 20 * c);")
    A("    }")
    A("")
    A("    function _setup(ConstraintInputs memory io, uint256 m) private pure {")
    if r > 1:
        A(f"        EF5 y1 = io.zetaPow2[{L.log_n - (r.bit_length() - 1)}];")
        for e in range(2, r):
            A(f"        EF5 y{e} = y{e - 1}.mul(y1);")
        for e in range(1, r):
            A(f"        KoalaBear5.storeWide(m + {PW + 64 * (e - 1)}, y{e});")
        terms = [f"EF5.wrap({h32(L.last[0])})"] + [f"y{e}.mulBase({h32(L.last[e])})" for e in range(1, r) if L.last[e]]
        expr = terms[0]
        for t in terms[1:]:
            expr = f"{expr}.add({t})"
        A(f"        _st(m + {S_LAST}, {expr});")
        sterms = [f"EF5.wrap({h32(L.slot_start[0])})"] + [
            f"y{e}.mulBase({h32(L.slot_start[e])})" for e in range(1, r) if L.slot_start[e]
        ]
        sexpr = sterms[0]
        for t in sterms[1:]:
            sexpr = f"{sexpr}.add({t})"
        A(f"        _st(m + {S_START}, {sexpr});")
    else:
        A(f"        _st(m + {S_LAST}, KoalaBear5.ONE);")
        A(f"        _st(m + {S_START}, KoalaBear5.ONE);")
    n = 1 << L.log_n
    A("        EF5 zeta = io.zetaPow2[0];")
    A(f"        EF5 zh = io.zetaPow2[{L.log_n}].subBase(1);")
    A("        EF5[] memory dn = new EF5[](5);")
    for s, row in enumerate(L.onehot):
        A(f"        dn[{s}] = zeta.subBase({h32(pow(TWO_ADIC[L.log_n], row, P))});")
    A("        KoalaBear5.batchInv(dn);")
    for s, row in enumerate(L.onehot):
        g = pow(TWO_ADIC[L.log_n], row, P)
        A(f"        _st(m + {S_E1 + 32 * s}, dn[{s}].mul(zh).mulBase({h32(g * inv(n) % P)}));")
    A("        EF5 a1 = io.alpha;")
    A("        EF5 a2 = a1.mul(a1);")
    A("        EF5 a4 = a2.mul(a2);")
    A("        EF5 a8 = a4.mul(a4);")
    A("        EF5 a16 = a8.mul(a8);")
    A("        EF5 a17 = a16.mul(a1);")
    A(f"        _st(m + {S_A2}, a2);")
    A(f"        _st(m + {S_A7}, a4.mul(a2).mul(a1));")
    A(f"        _st(m + {S_A8}, a8);")
    A(f"        _st(m + {S_A10}, a8.mul(a2));")
    A(f"        _st(m + {S_A16}, a16);")
    A(f"        _st(m + {S_A17}, a17);")
    A(f"        _st(m + {S_A19}, a17.mul(a2));")
    A("    }")
    A("")
    A("    function _rounds(ConstraintInputs memory io, uint256 m) private pure returns (EF5 acc) {")
    A("        EF5 alpha = io.alpha;")
    for i in range(k):
        A(f"        // Round {i}: M x^3 + c0 = (M^-1 y - d)^3 over T = 24 lanes.")
        A(f"        for (uint256 b; b < {T}; ++b) {{")
        A(f"            EF5 x = _l(io, {T * i} + b);")
        A("            KoalaBear5.storeWide(m + 64 * b, x.mul(x).mul(x));")
        A("        }")
        A("        _mv(m, _MDS_M);")
        A(f"        _pc(m, _PC_C{i}, {OUTL});")
        A(f"        KoalaBear5.storeWideCalldataLE(m, io.mainLocal + {20 * T * (i + 1)}, {T});")
        A("        _mv(m, _MDS_MI);")
        A(f"        _pc(m, _PC_D{i}, {OUTZ});")
        A(f"        for (uint256 a; a < {T}; ++a) {{")
        A(f"            EF5 z = _ld(m + {OUTZ} + 32 * a);")
        A(f"            acc = acc.mul(alpha).add(_ld(m + {OUTL} + 32 * a).sub(z.mul(z).mul(z)));")
        A("        }")
    A("    }")
    A("")
    A("    function _links(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {")
    A("        EF5 alpha = io.alpha;")
    A(f"        EF5 last = _ld(m + {S_LAST});")
    A(f"        EF5 chain = last.sub(_ld(m + {S_E1})).sub(_ld(m + {S_E2}));")
    A("        EF5 hd;")
    A("        EF5 he;")
    A("        for (uint256 j; j < 8; ++j) {")
    A("            EF5 nj = _n(io, j);")
    A(f"            hd = hd.mul(alpha).add(nj.sub(_l(io, {L.XK} + j)));")
    A("            he = he.mul(alpha).add(_n(io, 8 + j).sub(nj));")
    A("        }")
    s1 = "KoalaBear5.ONE.sub(last).add(chain)" if r > 1 else "chain"
    A(f"        acc = acc.mul(_ld(m + {S_A8})).add(io.isTransition.mul({s1}.mul(hd).add(chain.mul(_n(io, {L.BIT})).mul(he))));")
    if r > 1:
        A("        EF5 notLast = KoalaBear5.ONE.sub(last);")
        A("        EF5 h2;")
        A(f"        for (uint256 j = 8; j < {T}; ++j) {{")
        A(f"            h2 = h2.mul(alpha).add(_n(io, j).sub(_l(io, {L.XK} + j)));")
        A("        }")
        A(f"        acc = acc.mul(_ld(m + {S_A16})).add(notLast.mul(h2));")
    A("        EF5 hcap;")
    A(f"        for (uint256 j = 17; j < {T}; ++j) {{")
    A("            hcap = hcap.mul(alpha).add(_l(io, j));")
    A("        }")
    A(f"        acc = acc.mul(_ld(m + {S_A7})).add(_ld(m + {S_START}).mul(hcap));")
    A(f"        EF5 pathPrev = chain.sub(_ld(m + {S_E3}));")
    A(f"        acc = acc.mul(alpha).add(io.isTransition.mul(pathPrev.mul(_n(io, 16).subBase({DOMAIN_NODE}))));")
    A("        return acc;")
    A("    }")
    A("")
    A("    function _misc(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {")
    A("        EF5 alpha = io.alpha;")
    for c in (L.BIT, L.BRW, L.RAB, L.RBB):
        A("        {")
        A(f"            EF5 v = _l(io, {c});")
        A("            acc = acc.mul(alpha).add(v.mul(v.subBase(1)));")
        A("        }")
    A(f"        for (uint256 c = {L.G}; c < {L.G + 2 * D}; ++c) {{")
    A("            acc = acc.mul(alpha).add(_n(io, c).sub(_l(io, c)));")
    A("        }")
    A(f"        acc = acc.mul(alpha).add(_n(io, {L.BRW}).sub(_l(io, {L.BRW})));")
    A("        EF5 h;")
    A("        for (uint256 j; j < 8; ++j) {")
    A(f"            h = h.mul(alpha).add(_l(io, j).sub(_l(io, {L.G} + j)));")
    A("        }")
    A("        h = h.mul(alpha).add(_l(io, 8).subBase(1));")
    A("        for (uint256 j = 9; j < 16; ++j) {")
    A("            h = h.mul(alpha).add(_l(io, j));")
    A("        }")
    A(f"        h = h.mul(alpha).add(_l(io, 16).subBase({DOMAIN_NH}));")
    A(f"        h = h.mul(alpha).add(_l(io, {L.RAA}).sub(_l(io, {L.RAB})));")
    A(f"        h = h.mul(alpha).add(_l(io, {L.RBA}).sub(_l(io, {L.RBB})));")
    A(f"        acc = acc.mul(_ld(m + {S_A19})).add(io.isFirstRow.mul(h));")
    A(f"        EF5 la = _l(io, {L.RAA});")
    A(f"        EF5 lb = _l(io, {L.RBA});")
    A(f"        EF5 t1 = _n(io, {L.RAA}).sub(la.add(la)).sub(_n(io, {L.RAB}));")
    A(f"        EF5 t2 = _n(io, {L.RBA}).sub(lb.add(lb)).sub(_n(io, {L.RBB}));")
    A(f"        return acc.mul(_ld(m + {S_A2})).add(io.isTransition.mul(t1.mul(alpha).add(t2)));")
    A("    }")
    A("")
    A("    function _specials(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {")
    A("        EF5 alpha = io.alpha;")
    A("        uint256[] memory pv = io.publicValues;")
    A(f"        EF5 brw = _l(io, {L.BRW});")
    A(f"        EF5 vplo = _l(io, {L.H}).subBase(pv[24]).add(brw.mulBase(0x40000000));")
    A(f"        EF5 vphi = _l(io, {L.H + 1}).subBase(pv[25]).sub(brw);")
    A("        EF5 h;")
    A("        for (uint256 j; j < 8; ++j) {")
    A(f"            h = h.mul(alpha).add(_l(io, {L.XK} + j).subBase(pv[8 + j]));")
    A("        }")
    A("        h = h.mul(alpha).add(_n(io, 8).sub(vplo));")
    A("        h = h.mul(alpha).add(_n(io, 9).sub(vphi));")
    A("        for (uint256 j; j < 6; ++j) {")
    A(f"            h = h.mul(alpha).add(_n(io, 10 + j).sub(_l(io, {L.H + 2} + j)));")
    A("        }")
    A(f"        h = h.mul(alpha).add(_n(io, 16).subBase({DOMAIN_LEAF}));")
    A(f"        acc = acc.mul(_ld(m + {S_A17})).add(_ld(m + {S_E1}).mul(h));")
    A("        h = KoalaBear5.ZERO;")
    A("        for (uint256 j; j < 8; ++j) {")
    A(f"            h = h.mul(alpha).add(_l(io, {L.XK} + j).subBase(pv[16 + j]));")
    A("        }")
    A("        for (uint256 j; j < 8; ++j) {")
    A(f"            h = h.mul(alpha).add(_n(io, j).sub(_l(io, {L.G} + j)));")
    A("        }")
    A(f"        h = h.mul(alpha).add(_n(io, 16).subBase({DOMAIN_PK}));")
    A(f"        acc = acc.mul(_ld(m + {S_A17})).add(_ld(m + {S_E2}).mul(h));")
    A(f"        h = _n(io, {L.BIT});")
    A("        for (uint256 j; j < 8; ++j) {")
    A(f"            h = h.mul(alpha).add(_n(io, 8 + j).sub(_l(io, {L.H} + j)));")
    A("        }")
    A(f"        h = h.mul(alpha).add(_n(io, 16).subBase({DOMAIN_LEAF}));")
    A(f"        acc = acc.mul(_ld(m + {S_A10})).add(_ld(m + {S_E3}).mul(h));")
    A(f"        h = _l(io, {L.RAA}).sub(vplo).mul(alpha).add(_l(io, {L.RBA}).sub(vphi));")
    A(f"        acc = acc.mul(_ld(m + {S_A2})).add(_ld(m + {S_R29}).mul(h));")
    A("        h = KoalaBear5.ZERO;")
    A("        for (uint256 j; j < 8; ++j) {")
    A(f"            h = h.mul(alpha).add(_l(io, {L.XK} + j).subBase(pv[j]));")
    A("        }")
    A(f"        return acc.mul(_ld(m + {S_A8})).add(_ld(m + {S_ROOT}).mul(h));")
    A("    }")
    A("")
    A(f'    bytes private constant _MDS_M = hex"{pack_mat_hex(MDS)}";')
    A(f'    bytes private constant _MDS_MI = hex"{pack_mat_hex([[MI[a][b] * R_INV % P for b in range(T)] for a in range(T)])}";')
    for i in range(k):
        c0_rows = L.c0[i] if r > 1 else [[RC[2 * i][a]] for a in range(T)]
        d_rows = [[(P - c) % P for c in cs] for cs in L.d[i]] if r > 1 else [[(P - DV[i][a]) % P] for a in range(T)]
        A(f'    bytes private constant _PC_C{i} = hex"{pack_pc_hex(c0_rows)}";')
        A(f'    bytes private constant _PC_D{i} = hex"{pack_pc_hex(d_rows)}";')
    A("")
    lo += mv_shared_fn()
    A("")
    lo += pc_shared_fn(r)
    return "\n".join(lo) + "\n"


def main():
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        return
    src, out, name, k, log_n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    s = open(src).read()
    old = re.search(r"^contract (\w+) is UniStarkVerifier", s, re.M).group(1)
    start = s.index("    /// @dev Folds the AIR's constraints")
    head = (
        s[:start]
        .replace(f"contract {old} is", f"contract {name} is")
        .replace(f"/// @title {old}", f"/// @title {name}")
    )
    assert f"traceWidth: {Lay(k, log_n).width}," in head and f"logTraceHeight: {log_n}," in head
    open(out, "w").write(head + emit(Lay(k, log_n)) + "}\n")
    print(f"wrote {out} ({name}, k={k}, 2^{log_n} rows)")


if __name__ == "__main__":
    main()
