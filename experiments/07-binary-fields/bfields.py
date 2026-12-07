"""Binary fields for experiment 07: definitions, reference arithmetic and proofs of irreducibility.

Three representations are measured:

- GF(2^128) = GF(2)[x] / (x^128 + x^7 + x^2 + x + 1), the GHASH polynomial, as in
  experiment 02. Bit i of the integer is the coefficient of x^i.
- GF(2^192) = GF(2)[x] / P192, where P192 is the pentanomial x^192 + x^a + x^b + x^c + 1 with the
  smallest (a, b, c) in lexicographic order. No trinomial of degree 192 is irreducible (Swan:
  every trinomial of degree divisible by 8 is reducible), so a pentanomial is the sparsest choice.
  `search_p192()` finds it and `is_irreducible()` proves it irreducible with Rabin's test.
- GF(2^192) as Plonky3's `Poly192` at 0d80373, the challenge field of Flock: the cubic extension
  y^3 + y + 1 of GF(2^64) = GF(2)[x] / (x^64 + x^4 + x^3 + x + 1). An element is the integer
  a0 | a1 << 64 | a2 << 128 for a0 + a1 y + a2 y^2. A verifier of Flock proofs must compute in
  this representation, because its transcript hashes these coordinates.

`python3 bfields.py` checks every definition and prints the facts that results/fields.json records.
"""

from __future__ import annotations

import json
import random
import sys

# --------------------------------------------------------------------------
# GF(2)[x] arithmetic on Python integers


def clmul(a: int, b: int) -> int:
    """Carry-less product of two polynomials over GF(2)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def pmod(a: int, f: int) -> int:
    """a mod f in GF(2)[x]."""
    df = f.bit_length() - 1
    while a and a.bit_length() - 1 >= df:
        a ^= f << (a.bit_length() - 1 - df)
    return a


def pgcd(a: int, b: int) -> int:
    while b:
        a, b = b, pmod(a, b)
    return a


def pmulmod(a: int, b: int, f: int) -> int:
    return pmod(clmul(a, b), f)


def prime_factors(n: int) -> list:
    out, d = [], 2
    while d * d <= n:
        if n % d == 0:
            out.append(d)
            while n % d == 0:
                n //= d
        d += 1
    if n > 1:
        out.append(n)
    return out


def is_irreducible(f: int) -> bool:
    """Rabin's test: f of degree n is irreducible over GF(2) iff x^(2^n) = x mod f and
    gcd(x^(2^(n/q)) - x, f) = 1 for every prime q dividing n."""
    n = f.bit_length() - 1
    if n < 1:
        return False
    powers = {}
    x = 2
    t = x
    for i in range(1, n + 1):
        t = pmulmod(t, t, f)  # t = x^(2^i) mod f
        powers[i] = t
    if powers[n] != pmod(x, f):
        return False
    for q in prime_factors(n):
        if pgcd(f, powers[n // q] ^ x) != 1:
            return False
    return True


def pentanomial(n: int, a: int, b: int, c: int) -> int:
    return (1 << n) | (1 << a) | (1 << b) | (1 << c) | 1


def search_p192():
    """The irreducible x^192 + x^a + x^b + x^c + 1 with the smallest (a, b, c), a > b > c >= 1."""
    for a in range(3, 192):
        for b in range(2, a):
            for c in range(1, b):
                if is_irreducible(pentanomial(192, a, b, c)):
                    return (a, b, c)
    raise RuntimeError("no pentanomial found")


def trinomials_irreducible(n: int) -> list:
    """Every k with x^n + x^k + 1 irreducible (none exist for n = 192)."""
    return [k for k in range(1, n) if is_irreducible((1 << n) | (1 << k) | 1)]


# --------------------------------------------------------------------------
# Fields with a polynomial basis

GF128_TAPS = (7, 2, 1)
P192_TAPS = (7, 2, 1)  # checked against search_p192() by selfcheck()
GF64_POLY = (1 << 64) | (1 << 4) | (1 << 3) | (1 << 1) | 1  # Plonky3 Poly64


class PolyField:
    """GF(2^n) = GF(2)[x] / (x^n + sum x^t + 1), one integer per element."""

    kind = "poly"

    def __init__(self, name, label, n, taps, source):
        self.name, self.label, self.n, self.taps, self.source = name, label, n, taps, source
        self.poly = (1 << n) | sum(1 << t for t in taps) | 1
        self.elem_bytes = n // 8
        self.mask = (1 << n) - 1

    def reduce(self, z: int) -> int:
        return pmod(z, self.poly)

    def mul(self, a: int, b: int) -> int:
        return self.reduce(clmul(a, b))

    def add(self, a: int, b: int) -> int:
        return a ^ b

    def random(self, rng) -> int:
        return rng.getrandbits(self.n)

    def encode(self, a: int) -> bytes:
        return a.to_bytes(self.elem_bytes, "big")

    def pow(self, a: int, e: int) -> int:
        r = 1
        while e:
            if e & 1:
                r = self.mul(r, a)
            a = self.mul(a, a)
            e >>= 1
        return r


class TowerField:
    """Plonky3's Poly192 at 0d80373: GF(2^64)[y] / (y^3 + y + 1), GF(2^64) = GF(2)[x] / GF64_POLY.

    Integer layout a0 | a1 << 64 | a2 << 128 for a0 + a1 y + a2 y^2.
    """

    kind = "tower"
    name = "tower192"
    label = "GF(2^192), Plonky3 Poly192 (cubic over GF(2^64))"
    n = 192
    elem_bytes = 24
    mask = (1 << 192) - 1
    source = ("Plonky3 0d80373 binary-field/src/poly192.rs (y^3 = y + 1) over "
              "poly64.rs (x^64 + x^4 + x^3 + x + 1)")

    @staticmethod
    def limbs(a: int):
        m = (1 << 64) - 1
        return [a & m, (a >> 64) & m, (a >> 128) & m]

    @staticmethod
    def join(c) -> int:
        return c[0] | (c[1] << 64) | (c[2] << 128)

    @staticmethod
    def mul64(a: int, b: int) -> int:
        return pmod(clmul(a, b), GF64_POLY)

    def mul(self, a: int, b: int) -> int:
        # Plonky3's composed_mul: Karatsuba over three limbs, then y^3 = y + 1, y^4 = y^2 + y.
        a0, a1, a2 = self.limbs(a)
        b0, b1, b2 = self.limbs(b)
        m = self.mul64
        c0, c1, c2 = m(a0, b0), m(a1, b1), m(a2, b2)
        d01, d02, d12 = m(a0 ^ a1, b0 ^ b1), m(a0 ^ a2, b0 ^ b2), m(a1 ^ a2, b1 ^ b2)
        p1 = d01 ^ c0 ^ c1
        p2 = d02 ^ c0 ^ c1 ^ c2
        p3 = d12 ^ c1 ^ c2
        return self.join([c0 ^ p3, p1 ^ p3 ^ c2, p2 ^ c2])

    def mul_schoolbook(self, a: int, b: int) -> int:
        """The same product from the unreduced coefficients p0..p4 (a cross-check)."""
        a0, a1, a2 = self.limbs(a)
        b0, b1, b2 = self.limbs(b)
        p = [clmul(a0, b0), clmul(a0, b1) ^ clmul(a1, b0),
             clmul(a0, b2) ^ clmul(a1, b1) ^ clmul(a2, b0),
             clmul(a1, b2) ^ clmul(a2, b1), clmul(a2, b2)]
        c = [p[0] ^ p[3], p[1] ^ p[3] ^ p[4], p[2] ^ p[4]]
        return self.join([pmod(v, GF64_POLY) for v in c])

    def add(self, a, b):
        return a ^ b

    def random(self, rng):
        return rng.getrandbits(192)

    def encode(self, a):
        return a.to_bytes(24, "big")

    def pow(self, a, e):
        r = 1
        while e:
            if e & 1:
                r = self.mul(r, a)
            a = self.mul(a, a)
            e >>= 1
        return r


GF128 = PolyField("gf128", "GF(2^128)", 128, GF128_TAPS,
                  "x^128 + x^7 + x^2 + x + 1 (GHASH; experiment 02's GF(2^128))")
GF192 = PolyField("gf192", "GF(2^192)", 192, P192_TAPS,
                  "x^192 + x^7 + x^2 + x + 1 (the lexicographically first irreducible pentanomial; this experiment)")
TOWER = TowerField()
FIELDS = [GF128, GF192, TOWER]
BY_NAME = {f.name: f for f in FIELDS}


def cubic_has_no_root(cubic) -> bool:
    """Whether a cubic over GF(2^64) (coefficients low degree first) has no root in GF(2^64).

    A cubic is irreducible exactly when it has no root. It has one iff it shares a factor with
    y^(2^64) - y, whose roots are the elements of GF(2^64); Euclid over GF(2^64) finds the gcd.
    """
    m = TOWER.mul64

    def inv64(a):
        r, e = 1, 2**64 - 2
        while e:
            if e & 1:
                r = m(r, a)
            a = m(a, a)
            e >>= 1
        return r

    def deg(p):
        d = len(p) - 1
        while d >= 0 and p[d] == 0:
            d -= 1
        return d

    def rem(a, b):
        a = a[:]
        db = deg(b)
        ib = inv64(b[db])
        while deg(a) >= db:
            da = deg(a)
            c = m(a[da], ib)
            for i in range(db + 1):
                a[da - db + i] ^= m(c, b[i])
        return a

    def mulmod(u, v):
        out = [0] * (len(u) + len(v) - 1)
        for i, x in enumerate(u):
            for j, y in enumerate(v):
                out[i + j] ^= m(x, y)
        return (rem(out, cubic) + [0, 0, 0])[:3]

    t = [0, 1, 0]
    for _ in range(64):
        t = mulmod(t, t)  # y^(2^i) mod the cubic
    a, b = list(cubic), [t[0], t[1] ^ 1, t[2]]  # y^(2^64) - y mod the cubic
    while deg(b) >= 0:
        a, b = b, rem(a, b)
    return deg(a) == 0


def selfcheck(verbose: bool = True) -> dict:
    facts = {}
    assert is_irreducible(GF128.poly), "GHASH polynomial"
    facts["gf128"] = {"modulus": "x^128 + x^7 + x^2 + x + 1", "irreducible_rabin": True}
    found = search_p192()
    assert found == P192_TAPS, (found, P192_TAPS)
    assert is_irreducible(GF192.poly)
    trin = trinomials_irreducible(192)
    assert trin == [], trin
    facts["gf192"] = {
        "modulus": "x^192 + x^7 + x^2 + x + 1",
        "irreducible_rabin": True,
        "search": "lexicographically first (a, b, c) with x^192 + x^a + x^b + x^c + 1 irreducible",
        "irreducible_trinomials_of_degree_192": len(trin),
    }
    assert is_irreducible(GF64_POLY)
    assert cubic_has_no_root([1, 1, 0, 1])  # y^3 + y + 1
    assert not cubic_has_no_root([1, 0, 0, 1])  # control: y^3 + 1 has the root 1
    facts["tower192"] = {
        "modulus": "y^3 + y + 1 over GF(2^64) = GF(2)[x]/(x^64 + x^4 + x^3 + x + 1)",
        "gf64_irreducible_rabin": True,
        "cubic_has_no_root_in_gf64": True,
        "source": TOWER.source,
    }
    rng = random.Random(7)
    for f in FIELDS:
        for _ in range(4):
            a, b, c = f.random(rng), f.random(rng), f.random(rng)
            assert f.mul(a, b) == f.mul(b, a)
            assert f.mul(a, f.mul(b, c)) == f.mul(f.mul(a, b), c)
            assert f.mul(a, b ^ c) == f.mul(a, b) ^ f.mul(a, c)
            if a:
                # a^(2^n - 1) = 1 in a field of 2^n elements.
                assert f.pow(a, 2**f.n - 1) == 1, f.name
        if f is TOWER:
            for _ in range(4):
                a, b = f.random(rng), f.random(rng)
                assert f.mul(a, b) == f.mul_schoolbook(a, b)
    if verbose:
        print(json.dumps(facts, indent=1))
    return facts


if __name__ == "__main__":
    out = None
    if len(sys.argv) == 3 and sys.argv[1] == "--out":
        out = sys.argv[2]
    facts = selfcheck(verbose=out is None)
    if out:
        with open(out, "w") as fh:
            json.dump(facts, fh, indent=1)
            fh.write("\n")
    print("all field definitions check out")
