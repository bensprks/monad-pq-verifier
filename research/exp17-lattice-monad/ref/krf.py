"""Kronecker random-prime fingerprints (KRF): checking ring relations over Z[X]/(X^d+1) on the EVM.

A lattice verifier checks relations such as  sum_j a_j * z_j = t  in R_q = Z_q[X]/(X^d+1), where the
a_j are public (uniform mod q) and z_j, t come from the prover. KRF checks them as follows.

1. Lift to Z[X]: the prover also sends integer polynomials g (deg < d) and h (deg < d-1) with
       D(X) := sum_j a_j z_j - t - q*g - (X^d + 1)*h = 0      in Z[X],
   and the verifier range-checks z, t, g, h, so every coefficient of D is below 2^(k-1) in absolute
   value whatever the prover sends (a_j are canonical in [0, q)).
2. Kronecker: for such bounded D, D = 0 iff D(2^k) = 0 (signed base-2^k digits are unique).
3. Random prime: the verifier derives a prime P < 2^256 from the transcript (Proth form, certified by
   one MODEXP) and checks D(2^k) = 0 mod P, using only MULMOD/ADDMOD. A nonzero integer of B bits has
   at most B / 255 prime factors >= 2^255, so a cheating D passes with probability at most
   (B/255) / (number of possible P).
4. EVM layout: a public polynomial stored with its coefficients in k-bit slots, big-endian, is the
   big-endian integer a(2^k); its residue mod P is a Horner pass over 32-byte words,
   acc = acc * 2^256 + word (mod P): one MULMOD and one ADDMOD per 32 bytes, i.e. per 256/k
   coefficients, independent of the ring degree.

All arithmetic here is exact Python integers; this module is the reference the Yul kernels are
differentially tested against.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keccak import keccak256  # noqa: E402

# ------------------------------------------------------------------------------------------------
# Proth primes from the transcript
# ------------------------------------------------------------------------------------------------

PROTH_N = 128          # P = k * 2^128 + 1 with k odd, 2^127 <= k < 2^128, so 2^255 < P < 2^256
PROTH_OFF_BITS = 9     # prover chooses off in [0, 2^9); k = 2^127 | (H >> 139) << 10 | (2 off + 1)
PROTH_FREE_BITS = 117  # bits of k taken from the transcript hash


def _is_probable_prime(n: int, rounds: int = 32) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(n)
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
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


def proth_candidate(h: int, off: int) -> int:
    assert 0 <= off < (1 << PROTH_OFF_BITS)
    k = (1 << 127) | ((h >> 139) << 10) | (2 * off + 1)
    assert (1 << 127) <= k < (1 << 128) and k % 2 == 1
    return k * (1 << PROTH_N) + 1


def proth_prove(h: int):
    """Prover: smallest offset whose candidate is prime, and a Proth witness a (a^((P-1)/2) = -1)."""
    for off in range(1 << PROTH_OFF_BITS):
        p = proth_candidate(h, off)
        if _is_probable_prime(p):
            for a in range(3, 1000):
                if pow(a, (p - 1) // 2, p) == p - 1:
                    return p, off, a
    return None  # probability ~ (1 - 1/88)^512 ~ 3e-3? see proth_fail_probability()


def proth_verify(h: int, off: int, a: int) -> int:
    """Verifier: Proth's theorem (k < 2^n, a^((P-1)/2) = -1 mod P  =>  P prime). Returns P or 0."""
    if not (0 <= off < (1 << PROTH_OFF_BITS)) or not (1 < a < (1 << 256)):
        return 0
    p = proth_candidate(h, off)
    return p if pow(a, (p - 1) // 2, p) == p - 1 else 0


# ------------------------------------------------------------------------------------------------
# Ring arithmetic over Z and Z_q
# ------------------------------------------------------------------------------------------------

def poly_mul_z(a: list, b: list) -> list:
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] += x * y
    return out


def negacyclic_split(u: list, d: int):
    """u in Z[X] of degree <= 2d-2  ->  (r, h) with u = r + (X^d + 1) h, deg r < d, deg h < d - 1."""
    u = u + [0] * (2 * d - 1 - len(u))
    h = u[d:2 * d - 1]
    r = [u[i] - (h[i] if i < d - 1 else 0) for i in range(d)]
    return r, h


def lift_row(a_row: list, z: list, q: int, d: int):
    """For sum_j a_j z_j = t in R_q, return (t, g, h) with sum_j a_j z_j = t + q g + (X^d+1) h over Z."""
    u = [0] * (2 * d - 1)
    for aj, zj in zip(a_row, z):
        for i, c in enumerate(poly_mul_z(aj, zj)):
            u[i] += c
    r, h = negacyclic_split(u, d)
    t = [c % q for c in r]
    g = [(c - tc) // q for c, tc in zip(r, t)]
    return t, g, h + [0]  # pad h to length d (top coefficient 0)


# ------------------------------------------------------------------------------------------------
# Kronecker packing and fingerprints
# ------------------------------------------------------------------------------------------------

def kron(p: list, k: int) -> int:
    """p(2^k) as an exact integer (coefficients may be negative)."""
    acc = 0
    for c in reversed(p):
        acc = (acc << k) + c
    return acc


def pack_be(p: list, k: int) -> bytes:
    """Big-endian bytes of p(2^k) for coefficients in [0, 2^k): coefficient i in slot i (slot 0 = LSB)."""
    assert all(0 <= c < (1 << k) for c in p)
    nbytes = (len(p) * k + 7) // 8
    return kron(p, k).to_bytes(nbytes, "big")


def horner_words_mod(data: bytes, P: int) -> int:
    """What the Yul kernel computes: the big-endian integer `data` mod P, one 32-byte word at a time.

    Words are read from the start of `data` (most significant first); a short last word is treated
    as the low bytes of the integer, so the caller pads at the FRONT to a multiple of 32 bytes."""
    assert len(data) % 32 == 0
    R = pow(2, 256, P)
    acc = 0
    for i in range(0, len(data), 32):
        acc = (acc * R + int.from_bytes(data[i:i + 32], "big")) % P
    return acc


def pad_front(b: bytes) -> bytes:
    return b"\x00" * ((-len(b)) % 32) + b


def fp(p: list, k: int, P: int) -> int:
    return kron(p, k) % P


@dataclass
class RowCheck:
    a_row: list   # public ring elements, coefficients in [0, q)
    z: list       # prover's short ring elements
    t: list       # claimed product mod q, coefficients in [0, q)
    g: list       # lift quotients
    h: list


def required_slot_bits(m: int, d: int, q: int, beta_z: int, g_bound: int, h_bound: int) -> int:
    """Smallest k with every coefficient of D strictly below 2^(k-1) in absolute value."""
    bound = m * d * (q - 1) * beta_z + (q - 1) + q * g_bound + 2 * h_bound
    return bound.bit_length() + 1


def check_row_fp(rc: RowCheck, q: int, d: int, k: int, P: int) -> bool:
    Rd = pow(2, k * d, P)
    lhs = 0
    for aj, zj in zip(rc.a_row, rc.z):
        lhs = (lhs + fp(aj, k, P) * fp(zj, k, P)) % P
    rhs = (fp(rc.t, k, P) + q * fp(rc.g, k, P) + (Rd + 1) * fp(rc.h, k, P)) % P
    return lhs == rhs


def check_row_exact(rc: RowCheck, q: int, d: int) -> bool:
    u = [0] * (2 * d - 1)
    for aj, zj in zip(rc.a_row, rc.z):
        for i, c in enumerate(poly_mul_z(aj, zj)):
            u[i] += c
    r, _ = negacyclic_split(u, d)
    return all((c - tc) % q == 0 for c, tc in zip(r, rc.t))


def _selftest(seed: int = 1) -> None:
    rng = random.Random(seed)
    q, d, m, beta = (1 << 32) - 99, 64, 8, 1 << 10
    a_row = [[rng.randrange(q) for _ in range(d)] for _ in range(m)]
    z = [[rng.randrange(-beta, beta + 1) for _ in range(d)] for _ in range(m)]
    t, g, h = lift_row(a_row, z, q, d)
    gb = max(abs(c) for c in g)
    hb = max(abs(c) for c in h)
    k = required_slot_bits(m, d, q, beta, gb, hb)
    h_int = int.from_bytes(keccak256(b"exp17-krf-selftest"), "big")
    P, off, a = proth_prove(h_int)
    assert proth_verify(h_int, off, a) == P
    rc = RowCheck(a_row, z, t, g, h)
    assert check_row_exact(rc, q, d)
    assert check_row_fp(rc, q, d, k, P)
    # Exact D(2^k) is zero, as an integer.
    D = kron([0], k)
    lhs = sum(kron(aj, k) * kron(zj, k) for aj, zj in zip(a_row, z))
    D = lhs - kron(t, k) - q * kron(g, k) - ((1 << (k * d)) + 1) * kron(h, k)
    assert D == 0
    # Word-wise Horner over the stored layout equals the fingerprint.
    for aj in a_row:
        assert horner_words_mod(pad_front(pack_be(aj, k)), P) == fp(aj, k, P)
    # Cheats are rejected: wrong t, wrong g, wrong h, wrong z.
    for which in range(4):
        bad = RowCheck(a_row, [list(x) for x in z], list(t), list(g), list(h))
        i = rng.randrange(d)
        if which == 0:
            bad.t[i] = (bad.t[i] + 1) % q
        elif which == 1:
            bad.g[i] += 1
        elif which == 2:
            bad.h[min(i, d - 2)] += 1
        else:
            bad.z[0][i] += 1
        assert not check_row_fp(bad, q, d, k, P)
    print(f"krf selftest ok: q=2^32-99 d={d} m={m} beta=2^10 -> slot bits k={k}, P={P.bit_length()} bits,"
          f" off={off}, a={a}")


if __name__ == "__main__":
    _selftest()
