# SPDX-License-Identifier: MIT
"""Toy-field rank checks for the LeanZK HVZK argument.

Field F_p with p = 97 (p - 1 = 2^5 * 3), extension EF = F_p[t]/(m(t)) of degree D = 5.
Checks, as F_p-linear maps from the mask randomness to what the verifier sees:
  A. trace mask  P -> (Z_H/Z_R * P) at zeta, w*zeta (EF) and x_k, w*x_k (F_p)
     full rank iff r_T >= 2Q' + 2D  (Q' distinct query points)
  B. quotient masks s_1..s_{c-1} -> per-base-column openings at zeta (EF) and x_k (F_p)
     rank = D(c-1)(D+Q') iff r_q >= Q' + D
  C. FRI mask R (D base columns, deg < n) -> (R_e(zeta) for all e, B-mask on the whole LDE domain)
     injective (rank D*n) iff alpha not in F_p
"""

import random
import sys

p = 97
D = 5


def inv(a):
    return pow(a % p, p - 2, p)


# ---------- polynomials over F_p (lists, low degree first) ----------
def pmod(a, m):
    a = a[:]
    while len(a) >= len(m):
        c = a[-1] * inv(m[-1]) % p
        s = len(a) - len(m)
        for i, mi in enumerate(m):
            a[s + i] = (a[s + i] - c * mi) % p
        a.pop()
        while a and a[-1] == 0:
            a.pop()
    return a


def pmul(a, b):
    if not a or not b:
        return []
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i + j] = (r[i + j] + x * y) % p
    return r


def pgcd(a, b):
    while b:
        a, b = b, pmod(a, b)
    return a


def ppowmod(base, e, m):
    r = [1]
    b = pmod(base, m)
    while e:
        if e & 1:
            r = pmod(pmul(r, b), m)
        b = pmod(pmul(b, b), m)
        e >>= 1
    return r


def irreducible_quintic():
    rng = random.Random(1)
    while True:
        m = [rng.randrange(p) for _ in range(D)] + [1]
        if m[0] == 0:
            continue
        x = [0, 1]
        ok = True
        xp = x
        for _ in range(1, D // 2 + 1):
            xp = ppowmod(xp, p, m)
            diff = xp[:] + [0] * (2 - len(xp)) if len(xp) < 2 else xp[:]
            diff = [(diff[i] - (x[i] if i < 2 else 0)) % p for i in range(max(len(diff), 2))]
            while diff and diff[-1] == 0:
                diff.pop()
            g = pgcd(m, diff)
            if len(g) > 1:
                ok = False
                break
        if ok:
            return m


M = irreducible_quintic()


# ---------- EF arithmetic: elements are tuples of D coeffs ----------
def ef(a):
    a = list(a) + [0] * (D - len(a))
    return tuple(a[:D])


def eadd(a, b):
    return tuple((x + y) % p for x, y in zip(a, b))


def esub(a, b):
    return tuple((x - y) % p for x, y in zip(a, b))


def emul(a, b):
    return ef(pmod(pmul(list(a), list(b)), M))


def escal(c, a):
    return tuple(c * x % p for x in a)


def epow(a, e):
    r = ef([1])
    while e:
        if e & 1:
            r = emul(r, a)
        a = emul(a, a)
        e >>= 1
    return r


def einv(a):
    return epow(a, p**D - 2)


ZERO = ef([])
ONE = ef([1])


def in_base(a):
    return all(x == 0 for x in a[1:])


def frob(a, i=1):
    return epow(a, p**i)


# ---------- linear algebra over F_p ----------
def rank(rows):
    rows = [r[:] for r in rows]
    if not rows:
        return 0
    ncol = len(rows[0])
    rk = 0
    for c in range(ncol):
        piv = None
        for i in range(rk, len(rows)):
            if rows[i][c] % p:
                piv = i
                break
        if piv is None:
            continue
        rows[rk], rows[piv] = rows[piv], rows[rk]
        iv = inv(rows[rk][c])
        rows[rk] = [x * iv % p for x in rows[rk]]
        for i in range(len(rows)):
            if i != rk and rows[i][c]:
                f = rows[i][c]
                rows[i] = [(x - f * y) % p for x, y in zip(rows[i], rows[rk])]
        rk += 1
    return rk


def matrix_of(fn, ndim):
    """Rows = output coordinates; columns = input basis vectors. fn: F_p^ndim -> list of F_p."""
    cols = []
    for k in range(ndim):
        e = [0] * ndim
        e[k] = 1
        cols.append(fn(e))
    nout = len(cols[0])
    return [[cols[k][i] for k in range(ndim)] for i in range(nout)]


# ---------- domains ----------
def gen_of_order(order):
    g0 = 5  # a generator of F_97^*
    assert pow(g0, 96, p) == 1 and pow(g0, 48, p) != 1 and pow(g0, 32, p) != 1
    return pow(g0, 96 // order, p)


n = 16
LOG_BLOWUP = 1
w = gen_of_order(n)  # trace-domain generator
K = n << LOG_BLOWUP
wk = gen_of_order(K)
SHIFT = 5  # multiplicative generator, not in K
LDE = [SHIFT * pow(wk, i, p) % p for i in range(K)]
H = [pow(w, i, p) for i in range(n)]
assert not set(LDE) & set(H)


def peval_base_at_ef(coeffs, z):
    acc = ZERO
    for c in reversed(coeffs):
        acc = eadd(emul(acc, z), ef([c]))
    return acc


def peval_base(coeffs, x):
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % p
    return acc


def rand_zeta(rng):
    while True:
        z = ef([rng.randrange(p) for _ in range(D)])
        if not in_base(z):
            return z


def check_trace(rng, r_T, Q):
    R_rows = H[n - r_T:]
    zeta = rand_zeta(rng)
    zn = escal(w, zeta)
    xs = rng.sample(LDE, Q)
    pts = sorted(set(xs) | {w * x % p for x in xs})

    def zh_over_zr_base(x):
        num = (pow(x, n, p) - 1) % p
        den = 1
        for r in R_rows:
            den = den * (x - r) % p
        return num * inv(den) % p

    def zh_over_zr_ef(z):
        num = esub(epow(z, n), ONE)
        den = ONE
        for r in R_rows:
            den = emul(den, esub(z, ef([r])))
        return emul(num, einv(den))

    fz, fzn = zh_over_zr_ef(zeta), zh_over_zr_ef(zn)
    fx = {x: zh_over_zr_base(x) for x in pts}

    def reveal(P):
        out = list(emul(fz, peval_base_at_ef(P, zeta))) + list(emul(fzn, peval_base_at_ef(P, zn)))
        out += [fx[x] * peval_base(P, x) % p for x in pts]
        return out

    mat = matrix_of(reveal, r_T)
    return rank(mat), len(mat)


def check_quotient(rng, r_q, Q, c):
    Msplit = n - r_q
    zeta = rand_zeta(rng)
    xs = sorted(set(rng.sample(LDE, Q)))
    zM = epow(zeta, Msplit)
    # input: s_1..s_{c-1}, each an EF-poly of degree < r_q = D*r_q base coefficients
    ndim = (c - 1) * D * r_q

    def unpack(v):
        s = [[ZERO] * r_q for _ in range(c + 1)]
        idx = 0
        for j in range(1, c):
            for k in range(r_q):
                s[j][k] = ef(v[idx:idx + D])
                idx += D
        return s

    def reveal(v):
        s = unpack(v)
        out = []
        for j in range(c):
            # mask_j = -s_j + X^M s_{j+1}: coefficient vector length n over EF
            coeffs = [ZERO] * n
            for k in range(r_q):
                coeffs[k] = esub(coeffs[k], s[j][k])
                coeffs[Msplit + k] = eadd(coeffs[Msplit + k], s[j + 1][k])
            # base column e: coefficients' e-th coordinate
            for e in range(D):
                col = [cf[e] for cf in coeffs]
                out += list(peval_base_at_ef(col, zeta))
                out += [peval_base(col, x) for x in xs]
        return out

    mat = matrix_of(reveal, ndim)
    expected = (c - 1) * D * (D + len(xs))
    return rank(mat), expected, len(mat)


def check_fri_mask(rng, alpha_in_base):
    zeta = rand_zeta(rng)
    if alpha_in_base:
        alpha = ef([rng.randrange(1, p)])
    else:
        alpha = rand_zeta(rng)
    Koff = 7
    aK = epow(alpha, Koff)
    ndim = D * n  # R_0..R_{D-1}, each deg < n

    invd = {x: einv(esub(zeta, ef([x]))) for x in LDE}
    apows = [epow(alpha, e) for e in range(D)]

    def reveal(v):
        Rs = [v[e * n:(e + 1) * n] for e in range(D)]
        out = []
        Rz = [peval_base_at_ef(Rs[e], zeta) for e in range(D)]
        for e in range(D):
            out += list(Rz[e])
        for x in LDE:
            acc = ZERO
            for e in range(D):
                term = emul(esub(Rz[e], ef([peval_base(Rs[e], x)])), invd[x])
                acc = eadd(acc, emul(apows[e], term))
            out += list(emul(aK, acc))
        return out

    mat = matrix_of(reveal, ndim)
    return rank(mat), ndim


def main():
    rng = random.Random(2026)
    ok = True
    print(f"p={p}, D={D}, n={n}, |LDE|={K}, modulus={M}")
    # sanity: conjugates of zeta and w*zeta are disjoint
    for _ in range(20):
        z = rand_zeta(rng)
        cz = {frob(z, i) for i in range(D)}
        cw = {frob(escal(w, z), i) for i in range(D)}
        if cz & cw:
            ok = False
            print("conjugate collision", z)
    print("A. trace mask (2-row AIR): need r_T >= 2Q' + 2D")
    for Q in (1, 2, 3):
        for r_T in range(2 * Q + 2 * D - 2, 2 * Q + 2 * D + 2):
            if r_T + 1 >= n:
                continue
            rk, nout = check_trace(rng, r_T, Q)
            full = rk == nout
            want = r_T >= nout
            print(f"  Q={Q} r_T={r_T}: revealed coords={nout} rank={rk} full={full}")
            ok &= full == want
    print("B. quotient masks: need r_q >= Q' + D")
    for Q in (1, 2, 3):
        for c in (2, 3):
            for r_q in range(Q + D - 2, Q + D + 2):
                rk, expected, nout = check_quotient(rng, r_q, Q, c)
                print(f"  Q={Q} c={c} r_q={r_q}: rank={rk} hyperplane dim={expected}")
                ok &= (rk == expected) == (r_q >= Q + D)
    print("C. FRI mask R (rank should be D*n iff alpha not in F_p)")
    for base in (False, True):
        rk, ndim = check_fri_mask(rng, base)
        print(f"  alpha in F_p={base}: rank={rk} of {ndim}")
        ok &= (rk == ndim) == (not base)
    print("ALL OK" if ok else "MISMATCH")
    sys.exit(0 if ok else 1)


main()
