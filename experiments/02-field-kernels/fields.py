"""Candidate fields for experiment 02: parameters and reference arithmetic.

Everything the Yul generator, the on-chain checks and the soundness script
need to know about a field lives here, with a plain-Python implementation of
its arithmetic. The kernels are checked against this module, and this module
is checked against itself (`python3 fields.py` runs the self-checks).

Element encodings (calldata and the kernels' one-word representation):

- Extensions of 31-bit fields: d coefficients of 4 bytes each, big-endian,
  coefficient 0 first. In a 256-bit word this is "top-aligned lanes":
  coefficient i sits in bits [256 - 32(i+1), 256 - 32i).
- Goldilocks extensions: the same with 8-byte coefficients and 64-bit lanes.
- P191: one 24-byte big-endian value. BN254 Fr: one 32-byte value.
- GF(2^128): one 16-byte big-endian value; bit i is the coefficient of x^i.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from functools import lru_cache
from typing import List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------
# Primes

KOALABEAR = 2**31 - 2**24 + 1
BABYBEAR = 2**31 - 2**27 + 1
GOLDILOCKS = 2**64 - 2**32 + 1
MERSENNE31 = 2**31 - 1
BN254_FR = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001


def is_probable_prime(n: int, rounds: int = 64) -> bool:
    """Miller-Rabin with fixed small bases plus seeded random bases."""
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for q in small:
        if n % q == 0:
            return n == q
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(n)
    bases = small + [rng.randrange(2, n - 2) for _ in range(rounds)]
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def two_adicity(n: int) -> int:
    return (n & -n).bit_length() - 1


def pocklington_witness(p: int) -> Optional[int]:
    """A witness proving p prime by Pocklington's criterion with F = 2^v.

    If p - 1 = 2^v * R with 2^v > sqrt(p), then p is prime when some a has
    a^(p-1) = 1 (mod p) and gcd(a^((p-1)/2) - 1, p) = 1. Returns the smallest
    such a, or None if the criterion does not apply or finds none below 100.
    """
    v = two_adicity(p - 1)
    if (1 << (2 * v)) <= p:
        return None
    for a in range(2, 100):
        if pow(a, p - 1, p) != 1:
            return None  # p is composite
        if math.gcd(pow(a, (p - 1) // 2, p) - 1, p) == 1:
            return a
    return None


@lru_cache(maxsize=None)
def p191() -> Tuple[int, int, int]:
    """The ~192-bit NTT-friendly prime: p = 2^191 - c * 2^96 + 1, smallest c >= 1.

    Why this shape:
    - p < 2^191 leaves the top bit of a 3 x 64-bit limb representation free,
      which Montgomery multiplication in ark-ff needs for its no-carry path.
      An element still fits in 24 bytes of calldata.
    - p - 1 is divisible by 2^96, so p has two-adic subgroups far beyond any
      domain here, and 2^96 > sqrt(p) gives a short, checkable primality
      proof (Pocklington with F = 2^96) instead of a probabilistic test.
    Returns (p, c, pocklington witness).
    """
    c = 1
    while True:
        p = 2**191 - c * 2**96 + 1
        if is_probable_prime(p):
            a = pocklington_witness(p)
            if a is not None:
                return p, c, a
        c += 1


P191 = p191()[0]


# --------------------------------------------------------------------------
# Polynomials over F_p (coefficient lists, lowest degree first)

def poly_trim(a: List[int]) -> List[int]:
    while a and a[-1] == 0:
        a.pop()
    return a


def poly_mul(a: Sequence[int], b: Sequence[int], p: int) -> List[int]:
    if not a or not b:
        return []
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = (out[i + j] + x * y) % p
    return poly_trim(out)


def poly_divmod(a: Sequence[int], b: Sequence[int], p: int) -> Tuple[List[int], List[int]]:
    a = poly_trim(list(a))
    b = poly_trim(list(b))
    if not b:
        raise ZeroDivisionError("polynomial division by zero")
    inv_lead = pow(b[-1], -1, p)
    q = [0] * max(len(a) - len(b) + 1, 0)
    while len(a) >= len(b):
        shift = len(a) - len(b)
        coef = a[-1] * inv_lead % p
        q[shift] = coef
        for i, y in enumerate(b):
            a[shift + i] = (a[shift + i] - coef * y) % p
        poly_trim(a)
    return poly_trim(q), a


def poly_mod(a: Sequence[int], f: Sequence[int], p: int) -> List[int]:
    return poly_divmod(a, f, p)[1]


def poly_gcd(a: Sequence[int], b: Sequence[int], p: int) -> List[int]:
    a, b = poly_trim(list(a)), poly_trim(list(b))
    while b:
        a, b = b, poly_mod(a, b, p)
    if a:
        inv = pow(a[-1], -1, p)
        a = [x * inv % p for x in a]
    return a


def poly_powmod(base: Sequence[int], e: int, f: Sequence[int], p: int) -> List[int]:
    result = [1]
    base = poly_mod(base, f, p)
    while e:
        if e & 1:
            result = poly_mod(poly_mul(result, base, p), f, p)
        base = poly_mod(poly_mul(base, base, p), f, p)
        e >>= 1
    return result


def prime_factors(n: int) -> List[int]:
    out, q = [], 2
    while q * q <= n:
        if n % q == 0:
            out.append(q)
            while n % q == 0:
                n //= q
        q += 1
    if n > 1:
        out.append(n)
    return out


def is_irreducible(f: Sequence[int], p: int) -> bool:
    """Rabin's test for a monic f of degree d over F_p."""
    d = len(f) - 1
    x = [0, 1]

    def frob_power(k: int) -> List[int]:
        # X^(p^k) mod f
        r = x
        for _ in range(k):
            r = poly_powmod(r, p, f, p)
        return r

    if poly_trim([(a - b) % p for a, b in zip(frob_power(d) + [0] * d, x + [0] * d)]):
        return False
    for q in prime_factors(d):
        h = frob_power(d // q)
        h = (h + [0] * 2)[: max(len(h), 2)]
        h[1] = (h[1] - 1) % p
        if len(poly_gcd(f, poly_trim(h), p)) > 1:
            return False
    return True


def monic_from_rule(rule: Sequence[int], p: int) -> List[int]:
    """f(X) = X^d - sum_j rule[j] X^j, from the reduction rule X^d = sum_j rule[j] X^j."""
    return [(-r) % p for r in rule] + [1]


# --------------------------------------------------------------------------
# Field specifications


@lru_cache(maxsize=None)
def _reduction_matrix(d: int, rule: Tuple[int, ...]) -> List[List[int]]:
    cur = [[1 if k == m else 0 for k in range(d)] for m in range(d)]
    for m in range(d, 2 * d - 1):
        prev = cur[m - 1]
        top = prev[d - 1]
        nxt = [0] + prev[: d - 1]
        for j, r in enumerate(rule):
            nxt[j] += top * r
        cur.append(nxt)
    return [[cur[m][k] for m in range(2 * d - 1)] for k in range(d)]


@dataclass(frozen=True)
class ExtField:
    """F_p[X] / f(X), with f given by the reduction rule X^d = sum_j rule[j] X^j.

    `rule` holds small signed integers, as the Yul kernels use them directly.
    """

    name: str
    label: str
    p: int
    d: int
    rule: Tuple[int, ...]
    coeff_bytes: int  # bytes per base coefficient in calldata (4 or 8)
    base_label: str
    source: str  # where the polynomial comes from

    @property
    def kind(self) -> str:
        return "small"

    @property
    def lane_bits(self) -> int:
        return 8 * self.coeff_bytes

    @property
    def elem_bytes(self) -> int:
        return self.d * self.coeff_bytes

    @property
    def base_bytes(self) -> int:
        return self.coeff_bytes

    @property
    def bits(self) -> float:
        return self.d * math.log2(self.p)

    @property
    def base_bits(self) -> float:
        return math.log2(self.p)

    def modulus_poly(self) -> List[int]:
        return monic_from_rule(self.rule, self.p)

    # ---- reference arithmetic on coefficient lists ----
    def reduction_matrix(self) -> List[List[int]]:
        """R[k][m]: integer coefficient of X^k in X^m mod f, for m < 2d - 1.

        Computed over the integers from the small rule, so the Yul kernels can
        apply it to unreduced sums. Entries are reduced mod p only at the end.
        """
        return _reduction_matrix(self.d, self.rule)

    def mul(self, a: Sequence[int], b: Sequence[int]) -> List[int]:
        p, d = self.p, self.d
        t = [0] * (2 * d - 1)
        for i in range(d):
            for j in range(d):
                t[i + j] += a[i] * b[j]
        R = self.reduction_matrix()
        return [sum(R[k][m] * t[m] for m in range(2 * d - 1)) % p for k in range(d)]

    def add(self, a, b):
        return [(x + y) % self.p for x, y in zip(a, b)]

    def sub(self, a, b):
        return [(x - y) % self.p for x, y in zip(a, b)]

    def scalar(self, a, s):
        return [x * s % self.p for x in a]

    def pow(self, a, e):
        r = self.one()
        while e:
            if e & 1:
                r = self.mul(r, a)
            a = self.mul(a, a)
            e >>= 1
        return r

    def one(self):
        return [1] + [0] * (self.d - 1)

    def zero(self):
        return [0] * self.d

    def inv(self, a):
        """Inverse by the extended Euclidean algorithm on polynomials.

        Independent of the kernels' Frobenius-norm method; the self-check
        compares it with a^(p^d - 2).
        """
        if not any(a):
            return self.zero()
        p = self.p
        r0, r1 = self.modulus_poly(), poly_trim(list(a))
        s0, s1 = [], [1]
        while len(r1) > 1:
            q, rem = poly_divmod(r0, r1, p)
            r0, r1 = r1, rem
            qs = poly_mul(q, s1, p)
            s0, s1 = s1, poly_trim([(x - y) % p for x, y in zip(s0 + [0] * len(qs), qs + [0] * len(s0))])
        c = pow(r1[0], -1, p)
        return ([x * c % p for x in s1] + [0] * self.d)[: self.d]

    def frobenius_matrix(self) -> List[List[int]]:
        """M with frob(a)_k = sum_i M[k][i] a_i, where frob(a) = a^p."""
        d, p = self.d, self.p
        xp = poly_powmod([0, 1], p, self.modulus_poly(), p)
        cols = []
        cur = [1]
        for i in range(d):
            cols.append((cur + [0] * d)[:d])
            cur = poly_mod(poly_mul(cur, xp, p), self.modulus_poly(), p)
        return [[cols[i][k] for i in range(d)] for k in range(d)]

    def frobenius(self, a):
        M = self.frobenius_matrix()
        return [sum(M[k][i] * a[i] for i in range(self.d)) % self.p for k in range(self.d)]

    def random(self, rng: random.Random):
        return [rng.randrange(self.p) for _ in range(self.d)]

    # ---- encodings ----
    def encode(self, a) -> bytes:
        return b"".join(x.to_bytes(self.coeff_bytes, "big") for x in a)

    def decode(self, data: bytes):
        cb = self.coeff_bytes
        return [int.from_bytes(data[i * cb:(i + 1) * cb], "big") for i in range(self.d)]

    def to_word(self, a) -> int:
        """The kernels' one-word representation: top-aligned lanes."""
        return int.from_bytes(self.encode(a).ljust(32, b"\0"), "big")

    def from_word(self, w: int):
        return self.decode(w.to_bytes(32, "big"))

    def base_encode(self, x: int) -> bytes:
        return x.to_bytes(self.coeff_bytes, "big")

    def challenge(self, h0: int, h1: int):
        """Extension challenge from two 256-bit hash words (see kernels)."""
        if self.coeff_bytes == 4:
            words = [(h0 >> (64 * i)) & (2**64 - 1) for i in range(4)] + [
                (h1 >> (64 * i)) & (2**64 - 1) for i in range(4)
            ]
        else:
            words = [(h0 >> (128 * i)) & (2**128 - 1) for i in range(2)] + [
                (h1 >> (128 * i)) & (2**128 - 1) for i in range(2)
            ]
        return [w % self.p for w in words[: self.d]]


@dataclass(frozen=True)
class PrimeField:
    name: str
    label: str
    p: int
    elem_bytes: int
    source: str

    @property
    def kind(self) -> str:
        return "prime"

    d = 1

    @property
    def base_bytes(self) -> int:
        return self.elem_bytes

    @property
    def bits(self) -> float:
        return math.log2(self.p)

    @property
    def base_bits(self) -> float:
        return math.log2(self.p)

    def mul(self, a, b):
        return a * b % self.p

    def add(self, a, b):
        return (a + b) % self.p

    def sub(self, a, b):
        return (a - b) % self.p

    def inv(self, a):
        return pow(a, self.p - 2, self.p) if a else 0

    def one(self):
        return 1

    def zero(self):
        return 0

    def scalar(self, a, s):
        return a * s % self.p

    def random(self, rng):
        return rng.randrange(self.p)

    def encode(self, a) -> bytes:
        return a.to_bytes(self.elem_bytes, "big")

    def decode(self, data: bytes) -> int:
        return int.from_bytes(data[: self.elem_bytes], "big")

    def to_word(self, a) -> int:
        return a

    def from_word(self, w):
        return w

    def base_encode(self, x: int) -> bytes:
        return self.encode(x)

    def challenge(self, h0: int, h1: int):
        return h0 % self.p


GF2_128_POLY = (1 << 128) | 0x87  # x^128 + x^7 + x^2 + x + 1


def clmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def gf128_reduce(z: int) -> int:
    for i in range(z.bit_length() - 1, 127, -1):
        if (z >> i) & 1:
            z ^= GF2_128_POLY << (i - 128)
    return z


@dataclass(frozen=True)
class BinaryField:
    name: str = "gf2_128"
    label: str = "GF(2^128)"
    elem_bytes: int = 16
    source: str = "x^128 + x^7 + x^2 + x + 1 (the GHASH/POLYVAL polynomial; Plonky3 p3-binary-field Ghash128)"

    @property
    def kind(self) -> str:
        return "binary"

    d = 1
    p = 2

    @property
    def base_bytes(self) -> int:
        return self.elem_bytes

    @property
    def bits(self) -> float:
        return 128.0

    @property
    def base_bits(self) -> float:
        return 128.0

    def mul(self, a, b):
        return gf128_reduce(clmul(a, b))

    def add(self, a, b):
        return a ^ b

    def sub(self, a, b):
        return a ^ b

    def inv(self, a):
        if not a:
            return 0
        r, e = 1, 2**128 - 2
        while e:
            if e & 1:
                r = self.mul(r, a)
            a = self.mul(a, a)
            e >>= 1
        return r

    def one(self):
        return 1

    def zero(self):
        return 0

    def random(self, rng):
        return rng.getrandbits(128)

    def encode(self, a) -> bytes:
        return a.to_bytes(16, "big")

    def decode(self, data: bytes) -> int:
        return int.from_bytes(data[:16], "big")

    def to_word(self, a):
        return a

    def from_word(self, w):
        return w

    def base_encode(self, x):
        return self.encode(x)

    def challenge(self, h0, h1):
        return h0 & (2**128 - 1)


KB = "KoalaBear"
BB = "BabyBear"
GL = "Goldilocks"
M31 = "Mersenne-31"
P3 = "Plonky3 0d80373"

FIELDS = [
    ExtField("kb4", "KoalaBear⁴", KOALABEAR, 4, (3, 0, 0, 0), 4, KB, f"X^4 - 3 ({P3}, BinomialExtensionData<4>)"),
    ExtField("kb5", "KoalaBear⁵", KOALABEAR, 5, (1, 0, -1, 0, 0), 4, KB, f"X^5 + X^2 - 1 ({P3}, QuinticTrinomialExtensionField)"),
    # Degree 6 has no binomial form (p - 1 = 2^24 * 127 has no factor 3);
    # the trinomial is the first X^6 - X - c found irreducible (see search_kb6).
    ExtField("kb6", "KoalaBear⁶", KOALABEAR, 6, None, 4, KB, "X^6 - X - c, smallest irreducible c (this experiment; not in Plonky3)"),
    ExtField("kb8", "KoalaBear⁸", KOALABEAR, 8, (3, 0, 0, 0, 0, 0, 0, 0), 4, KB, f"X^8 - 3 ({P3}, BinomialExtensionData<8>)"),
    ExtField("bb4", "BabyBear⁴", BABYBEAR, 4, (11, 0, 0, 0), 4, BB, f"X^4 - 11 ({P3}, BinomialExtensionData<4>)"),
    ExtField("bb5", "BabyBear⁵", BABYBEAR, 5, (2, 0, 0, 0, 0), 4, BB, f"X^5 - 2 ({P3}, BinomialExtensionData<5>)"),
    ExtField("gl2", "Goldilocks²", GOLDILOCKS, 2, (7, 0), 8, GL, f"X^2 - 7 ({P3}, BinomialExtensionData<2>)"),
    ExtField("gl3", "Goldilocks³", GOLDILOCKS, 3, (1, 1, 0), 8, GL, f"X^3 - X - 1 ({P3}, CubicTrinomialExtensionField)"),
    # Plonky3 builds this as Complex<M31>[u]/(u^2 - (2 + i)); with i^2 = -1 that
    # is u^4 - 4u^2 + 5 over M31, used here in the power basis of u.
    ExtField("m31_4", "Mersenne-31⁴", MERSENNE31, 4, (-5, 0, 4, 0), 4, M31, f"u^4 - 4u^2 + 5, the power basis of ({P3}) Complex<M31>[u]/(u^2 - 2 - i)"),
    PrimeField("p191", "P191", P191, 24, "2^191 - c*2^96 + 1, smallest prime c (this experiment)"),
    PrimeField("bn254", "BN254 Fr", BN254_FR, 32, "BN254 scalar field, as a prime field only"),
    BinaryField(),
]


@lru_cache(maxsize=None)
def search_kb6() -> Tuple[int, ...]:
    """Smallest c >= 1 with X^6 - X - c irreducible over KoalaBear.

    X^6 = X + c keeps every reduction coefficient positive, so the kernel
    needs no bias term.
    """
    for c in range(1, 1000):
        rule = (c, 1, 0, 0, 0, 0)
        if is_irreducible(monic_from_rule(rule, KOALABEAR), KOALABEAR):
            return rule
    raise RuntimeError("no irreducible X^6 - X - c below 1000")


def _resolve() -> list:
    out = []
    for f in FIELDS:
        if isinstance(f, ExtField) and f.rule is None:
            rule = search_kb6()
            f = ExtField(f.name, f.label, f.p, f.d, rule, f.coeff_bytes, f.base_label,
                         f"X^6 - X - {rule[0]} (smallest c with X^6 - X - c irreducible; this experiment, not in Plonky3)")
        out.append(f)
    return out


FIELDS = _resolve()
BY_NAME = {f.name: f for f in FIELDS}


def selfcheck(verbose: bool = True) -> dict:
    """Checks every field definition. Returns facts worth recording."""
    rng = random.Random(1)
    facts = {}
    for p in (KOALABEAR, BABYBEAR, GOLDILOCKS, MERSENNE31, BN254_FR, P191):
        assert is_probable_prime(p), p
    p, c, a = p191()
    facts["p191"] = {
        "p": hex(p), "c": c, "bits": p.bit_length(), "two_adicity": two_adicity(p - 1),
        "pocklington_witness": a,
        "proof": "p - 1 = 2^v * R with 2^v > sqrt(p); a^(p-1) = 1 and gcd(a^((p-1)/2) - 1, p) = 1 (Pocklington)",
    }
    for f in FIELDS:
        if isinstance(f, ExtField):
            assert is_irreducible(f.modulus_poly(), f.p), f.name
            for _ in range(5):
                x, y = f.random(rng), f.random(rng)
                assert f.mul(f.inv(x), x) == f.one(), f.name
                assert f.inv(x) == f.pow(x, f.p**f.d - 2), f.name
                assert f.frobenius(x) == f.pow(x, f.p), f.name
                assert f.from_word(f.to_word(x)) == x
            facts[f.name] = {"modulus": f.source, "rule": list(f.rule), "irreducible": True}
        else:
            for _ in range(5):
                x = f.random(rng)
                if x:
                    assert f.mul(f.inv(x), x) == f.one(), f.name
    if verbose:
        for k, v in facts.items():
            print(k, v)
    return facts


if __name__ == "__main__":
    selfcheck()
    print("all field definitions check out")
