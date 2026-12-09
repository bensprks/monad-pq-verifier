#!/usr/bin/env python3
"""Withdrawal statement under Rescue-Prime-KoalaBear-16, as an AIR with k rounds per row.

Statement (36 permutations; C(a, b) = (perm(a || b)[0..8] + a) mod P, truncated feed-forward):

    NH   = C(n, TAU)                     nullifier (public)
    C'   = C(P', (v'_lo, v'_hi, l))      change note (public); v' = v - w with borrow, both limbs < 2^30
    P    = C(n, s)                       note precommitment
    L    = C(P, (v_lo, v_hi, l))         leaf
    root = 32 levels of C over (node, sibling) ordered by a direction bit (public)

Private: n, s (8 each), v_lo, v_hi (< 2^30, checked at deposit), label l (6), P' (8), siblings,
bits. Public: root, NH, C', w_lo, w_hi (< 2^30, checked by the contract).

Layout. A permutation takes R = 8 / k rows (a slot); a row holds the states X_0..X_k (k rounds).
Slots: 0 NH, 1 C', 2 P, 3 L, 4..35 path, then padding slots that continue the chain to the end of
the trace. Columns: X_0..X_k (16 each), BIT, G (n, 8, constant), H ((v_lo, v_hi, l), 8, constant),
BRW (borrow, constant), RAB/RAA and RBB/RBA (bit and accumulator of the two 30-bit range checks).

Constraints, all of degree <= 3 (selectors are periodic columns of degree < 1 trace multiple):
- round i: M X_i^3 + c0_i = (M^-1 (X_{i+1} - c1_i))^3, 16 per round, no selector;
- link (transition rows): interior rows chain X_k to the next row's X_0; boundary rows wire the
  digest into the next slot's input at the side the next BIT names, except after E1 and E2;
- registers constant; booleans; the range-check recurrences; one-hot rows E1, E2, E3, R29, ROOT.

`python3 -I withdraw.py` builds traces for k = 1, 2, 4, 8 and checks every constraint on every row.
"""

import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rescue_ref import P, ROUNDS, Rescue  # noqa: E402

T = 16
D = 8
TAU = [1, 0, 0, 0, 0, 0, 0, 0]
LIMB = 30
SLOT_NH, SLOT_CP, SLOT_P, SLOT_L, SLOT_PATH0 = 0, 1, 2, 3, 4
DEPTH = 32
SLOTS_USED = SLOT_PATH0 + DEPTH  # 36
RC_ROWS = LIMB  # range-check window rows 0..29


class Layout:
    def __init__(self, k, log_n=None):
        assert ROUNDS % k == 0
        self.k = k
        self.r = ROUNDS // k  # rows per slot
        rows_needed = max(SLOTS_USED * self.r, RC_ROWS, 64)
        self.log_n = log_n or (rows_needed - 1).bit_length()
        self.n = 1 << self.log_n
        assert self.n >= SLOTS_USED * self.r
        self.slots = self.n // self.r
        self.x = lambda i, j: T * i + j
        self.BIT = T * (k + 1)
        self.G = self.BIT + 1
        self.H = self.G + D
        self.BRW = self.H + D
        self.RAB, self.RAA, self.RBB, self.RBA = self.BRW + 1, self.BRW + 2, self.BRW + 3, self.BRW + 4
        # When r > 1 (k < 8), carry the 8 left-input lanes across the slot for feed-forward.
        # When r == 1 (k == 8), X_0[0..8] is already on the same row, so no carry columns are needed.
        self.FF = self.RBA + 1 if self.r > 1 else None
        self.width = (self.FF + D) if self.r > 1 else (self.RBA + 1)
        b = lambda s: s * self.r + self.r - 1  # noqa: E731
        self.onehots = {"E1": b(SLOT_NH), "E2": b(SLOT_CP), "E3": b(SLOT_P), "R29": RC_ROWS - 1,
                        "ROOT": b(SLOT_PATH0 + DEPTH - 1)}
        self.num_public = 3 * D + 2

    def shape(self):
        per_round = 16
        ff_cons = 2 * D if self.r > 1 else 0
        n_cons = (self.k * per_round + (T if self.r > 1 else D) + ff_cons + 4 + 2 * D + 1
                  + 2 * D + 2 + 2 + 2 * D + 2 * D + D + 1 + 2 + D)
        return {"k": self.k, "rows_per_slot": self.r, "log_height": self.log_n, "width": self.width,
                "constraints": n_cons, "degree": 3, "public_values": self.num_public,
                "periodic": {"round_constants": 0 if self.r == 1 else 2 * T * self.k, "period": self.r,
                             "last": 0 if self.r == 1 else 1, "slot_start": 0 if self.r == 1 else 1,
                             "one_hot": len(self.onehots)},
                "slots": self.slots, "slots_used": SLOTS_USED, "rows_used": SLOTS_USED * self.r}


def witness(rng, rescue):
    f = lambda: rng.randrange(P)  # noqa: E731
    n = [f() for _ in range(D)]
    s = [f() for _ in range(D)]
    v_lo, v_hi = rng.randrange(1 << LIMB), rng.randrange(1, 1 << LIMB)
    w_hi = rng.randrange(v_hi)
    w_lo = rng.randrange(1 << LIMB)
    label = [f() for _ in range(6)]
    p_new = [f() for _ in range(D)]
    borrow = 1 if v_lo < w_lo else 0
    vp_lo = v_lo - w_lo + (borrow << LIMB)
    vp_hi = v_hi - w_hi - borrow
    assert 0 <= vp_lo < (1 << LIMB) and 0 <= vp_hi < (1 << LIMB)
    sibs = [[f() for _ in range(D)] for _ in range(DEPTH)]
    bits = [rng.randrange(2) for _ in range(DEPTH)]
    return dict(n=n, s=s, v=(v_lo, v_hi), w=(w_lo, w_hi), label=label, p_new=p_new, borrow=borrow,
                vp=(vp_lo, vp_hi), sibs=sibs, bits=bits)


def slot_inputs(w, rescue, slots, rng):
    """The 16-element input and direction bit of every slot, and the public values."""
    vl = [w["v"][0], w["v"][1]] + w["label"]
    vpl = [w["vp"][0], w["vp"][1]] + w["label"]
    ins = [None] * slots
    bits = [0] * slots
    ins[SLOT_NH] = w["n"] + TAU
    ins[SLOT_CP] = w["p_new"] + vpl
    ins[SLOT_P] = w["n"] + w["s"]
    nh = rescue.compress(w["n"], TAU)
    cp = rescue.compress(w["p_new"], vpl)
    p = rescue.compress(w["n"], w["s"])
    ins[SLOT_L] = p + vl
    node = rescue.compress(p, vl)
    for i in range(DEPTH):
        b, sib = w["bits"][i], w["sibs"][i]
        ins[SLOT_PATH0 + i] = (sib + node) if b else (node + sib)
        bits[SLOT_PATH0 + i] = b
        node = rescue.compress(*((sib, node) if b else (node, sib)))
    root = node
    for s in range(SLOTS_USED, slots):  # padding: the chain continues with arbitrary siblings
        b, sib = rng.randrange(2), [rng.randrange(P) for _ in range(D)]
        ins[s] = (sib + node) if b else (node + sib)
        bits[s] = b
        node = rescue.compress(*((sib, node) if b else (node, sib)))
    pis = root + nh + cp + [w["w"][0], w["w"][1]]
    return ins, bits, pis


def build_trace(lay, rescue, w, rng):
    ins, bits, pis = slot_inputs(w, rescue, lay.slots, rng)
    rows = [[0] * lay.width for _ in range(lay.n)]
    for s in range(lay.slots):
        st = rescue.states(ins[s])
        for j in range(lay.r):
            row = rows[s * lay.r + j]
            for i in range(lay.k + 1):
                row[lay.x(i, 0):lay.x(i, 0) + T] = st[j * lay.k + i]
            if j == 0:
                row[lay.BIT] = bits[s]
            if lay.r > 1:
                row[lay.FF:lay.FF + D] = st[0][:D]
    vl = [w["v"][0], w["v"][1]] + w["label"]
    racc = [0, 0]
    for r, row in enumerate(rows):
        row[lay.G:lay.G + D] = w["n"]
        row[lay.H:lay.H + D] = vl
        row[lay.BRW] = w["borrow"]
        for c, (bc, ac) in enumerate(((lay.RAB, lay.RAA), (lay.RBB, lay.RBA))):
            bit = (w["vp"][c] >> (LIMB - 1 - r)) & 1 if r < RC_ROWS else 0
            racc[c] = (2 * racc[c] + bit) % P
            row[bc], row[ac] = bit, racc[c]
    return rows, pis


def check(lay, rescue, rows, pis):
    """Evaluates every constraint on every row over the base field (wrap-around next row)."""
    m, mi, rc = rescue.m, rescue.m_inv, rescue.rc
    root, nh, cp, w_lo, w_hi = pis[0:8], pis[8:16], pis[16:24], pis[24], pis[25]
    bad = []
    for r in range(lay.n):
        loc, nxt = rows[r], rows[(r + 1) % lay.n]
        jrow = r % lay.r
        last = int(jrow == lay.r - 1)
        slot_start = int(jrow == 0)
        oh = {k: int(r == v) for k, v in lay.onehots.items()}
        is_first, is_last = int(r == 0), int(r == lay.n - 1)
        chain = last - oh["E1"] - oh["E2"]
        cons = []
        for i in range(lay.k):
            rnd = jrow * lay.k + i
            x = loc[lay.x(i, 0):lay.x(i, 0) + T]
            y = loc[lay.x(i + 1, 0):lay.x(i + 1, 0) + T]
            lhs = [(a + b) % P for a, b in zip([sum(m[a][b] * pow(x[b], 3, P) for b in range(T)) for a in range(T)],
                                               rc[2 * rnd])]
            z = [sum(mi[a][b] * (y[b] - rc[2 * rnd + 1][b]) for b in range(T)) % P for a in range(T)]
            cons += [(a - pow(b, 3, P)) % P for a, b in zip(lhs, z)]
        xk = loc[lay.x(lay.k, 0):lay.x(lay.k, 0) + T]
        ff = loc[lay.FF:lay.FF + D] if lay.r > 1 else loc[lay.x(0, 0):lay.x(0, 0) + D]
        o = [(xk[j] + ff[j]) % P for j in range(D)]
        nx = nxt[lay.x(0, 0):lay.x(0, 0) + T]
        nbit = nxt[lay.BIT]
        for j in range(D):
            wire = (1 - nbit) * (nx[j] - o[j]) + nbit * (nx[D + j] - o[j])
            cons.append((1 - is_last) * ((1 - last) * (nx[j] - xk[j]) + chain * wire))
        if lay.r > 1:
            cons += [(1 - last) * (nx[j] - xk[j]) for j in range(D, T)]
            cons += [slot_start * (loc[lay.FF + j] - loc[lay.x(0, j)]) for j in range(D)]
            cons += [(1 - last) * (nxt[lay.FF + j] - loc[lay.FF + j]) for j in range(D)]
        for c in (lay.BIT, lay.BRW, lay.RAB, lay.RBB):
            cons.append(loc[c] * (loc[c] - 1))
        cons += [nxt[c] - loc[c] for c in list(range(lay.G, lay.G + 2 * D)) + [lay.BRW]]
        x0 = loc[lay.x(0, 0):lay.x(0, 0) + T]
        g, h, brw = loc[lay.G:lay.G + D], loc[lay.H:lay.H + D], loc[lay.BRW]
        cons += [is_first * (x0[j] - g[j]) for j in range(D)]
        cons += [is_first * (x0[D + j] - TAU[j]) for j in range(D)]
        cons += [is_first * (loc[lay.RAA] - loc[lay.RAB]), is_first * (loc[lay.RBA] - loc[lay.RBB])]
        cons += [(1 - is_last) * (nxt[lay.RAA] - 2 * loc[lay.RAA] - nxt[lay.RAB]),
                 (1 - is_last) * (nxt[lay.RBA] - 2 * loc[lay.RBA] - nxt[lay.RBB])]
        vp_lo = h[0] - w_lo + brw * (1 << LIMB)
        vp_hi = h[1] - w_hi - brw
        cons += [oh["E1"] * (o[j] - nh[j]) for j in range(D)]
        cons += [oh["E1"] * (nx[D] - vp_lo), oh["E1"] * (nx[D + 1] - vp_hi)]
        cons += [oh["E1"] * (nx[D + 2 + j] - h[2 + j]) for j in range(6)]
        cons += [oh["E2"] * (o[j] - cp[j]) for j in range(D)]
        cons += [oh["E2"] * (nx[j] - g[j]) for j in range(D)]
        cons += [oh["E3"] * nbit] + [oh["E3"] * (nx[D + j] - h[j]) for j in range(D)]
        cons += [oh["R29"] * (loc[lay.RAA] - vp_lo), oh["R29"] * (loc[lay.RBA] - vp_hi)]
        cons += [oh["ROOT"] * (o[j] - root[j]) for j in range(D)]
        nz = [i for i, c in enumerate(cons) if c % P]
        if nz:
            bad.append((r, nz[:5]))
    return bad, len(cons)


def main():
    rescue = Rescue(T)
    out = []
    for k in (1, 2, 4, 8):
        lay = Layout(k)
        rng = random.Random(1000 + k)
        w = witness(rng, rescue)
        rows, pis = build_trace(lay, rescue, w, rng)
        bad, ncons = check(lay, rescue, rows, pis)
        assert not bad, f"k={k}: violated {bad[:3]}"
        sh = lay.shape()
        assert sh["constraints"] == ncons, (sh["constraints"], ncons)
        # A tampered trace must fail: flip one path sibling's direction bit.
        r_bad = (SLOT_PATH0 + 5) * lay.r
        rows[r_bad][lay.BIT] ^= 1
        assert check(lay, rescue, rows, pis)[0], "tampered trace accepted"
        out.append(sh)
        print(json.dumps(sh))


if __name__ == "__main__":
    main()
