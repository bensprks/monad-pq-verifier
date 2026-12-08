#!/usr/bin/env python3
"""Core-SVP estimates for M-SIS and M-LWE (pure Python, no dependencies).

Cost model (named, as in the Kyber/Dilithium round-3 specifications):
  - BKZ with block size b costs one SVP call in dimension b;
  - classical core-SVP 2^(0.292 b) (BDGL16 sieve), quantum core-SVP 2^(0.265 b) (Laarhoven's
    quantum sieve, as used by Kyber/Dilithium).
Root Hermite factor of BKZ-b: delta(b) = ((pi b)^(1/b) b / (2 pi e))^(1/(2(b-1))) (Chen's
asymptotic formula, valid for b >= 50).

M-SIS (l2): the attacker runs BKZ-b on the q-ary lattice of w chosen columns (n_int <= w <= m) and
finds a vector of length min(q, delta^w q^(n_int/w)); secure for bound beta if that exceeds beta
for every w. l_inf bounds are converted conservatively: beta_2 = beta_inf * sqrt(m), which can
only under-estimate security (an attacker's l2-short vector need not be l_inf-short).

M-LWE (primal uSVP, ADPS16 "2016 estimate"): embedding lattice of dimension D = m + n + 1 and
volume q^m succeeds with block size b when sigma sqrt(b) <= delta(b)^(2b - D) q^(m/D).

These are the formulas the lattice estimator's `RC.ADPS16` / `RC.LaaMosPol14` cost models and
`MSIS.lattice` / `LWE.primal_usvp` implement; the pinned estimator run is a separate
cross-check (dual and hybrid attacks are not modelled here).
"""
from __future__ import annotations

import math
import sys

CLASSICAL = 0.292
QUANTUM = 0.265


def delta(b: int) -> float:
    return ((math.pi * b) ** (1.0 / b) * b / (2 * math.pi * math.e)) ** (1.0 / (2 * (b - 1)))


def sis_l2_blocksize(n_int: int, m: int, q: int, beta: float, bmax: int = 3000) -> int:
    """Smallest BKZ block size that finds a nonzero x with A x = 0 mod q, |x|_2 <= beta."""
    if beta >= q:
        return 0  # q e_1 already solves it
    logq = math.log(q)
    for b in range(50, bmax):
        ld = math.log(delta(b))
        # optimal number of columns w* = sqrt(n log q / log delta), clipped to [n_int, m]
        w_opt = math.sqrt(n_int * logq / ld)
        best = math.inf
        for w in {max(n_int, min(m, int(w_opt))), max(n_int, min(m, int(w_opt) + 1)), m}:
            if w < 1:
                continue
            length = min(logq, w * ld + n_int * logq / w)
            best = min(best, length)
        if best <= math.log(beta):
            return b
    return bmax


def lwe_primal_blocksize(n: int, m_max: int, q: int, sigma: float, bmax: int = 3000) -> int:
    """Smallest b such that primal uSVP succeeds for some m <= m_max samples (secret and error both
    of standard deviation sigma; for M-LWE n = k d and m_max = l d)."""
    logq = math.log(q)
    for b in range(50, bmax):
        ld = math.log(delta(b))
        lhs = math.log(sigma) + 0.5 * math.log(b)
        # rhs is concave in m: scan a coarse grid then refine
        step = max(1, m_max // 256)
        for m in list(range(step, m_max + 1, step)) + [m_max]:
            D = m + n + 1
            rhs = (2 * b - D) * ld + m * logq / D
            if lhs <= rhs:
                return b
    return bmax


def bits(b: int) -> dict:
    return {"block": b, "classical": round(CLASSICAL * b, 1), "quantum": round(QUANTUM * b, 1)}


def sigma_uniform(eta: int) -> float:
    """Std of the uniform distribution on {-eta, ..., eta}."""
    return math.sqrt(eta * (eta + 1) / 3)


def _selftest() -> None:
    # Kyber-512 (n = 2*256, q = 3329, eta = 3 secret / 2+1 error ~ use eta = 3): spec reports
    # primal core-SVP block size ~ 400-405 (2^118 classical).
    b = lwe_primal_blocksize(512, 512, 3329, math.sqrt(1.5))
    assert 380 <= b <= 420, b
    # Kyber-768: ~ b = 625 (2^182 classical)
    b = lwe_primal_blocksize(768, 768, 3329, 1.0)
    assert 600 <= b <= 650, b
    # Dilithium-2 M-SIS (round-3 spec Table 1, l_inf bound 4 gamma_2 = 380,416 -> 2^? ); our l2
    # conversion is conservative, so only check monotonicity in beta and q.
    b1 = sis_l2_blocksize(1024, 2048, 8380417, 2**18)
    b2 = sis_l2_blocksize(1024, 2048, 8380417, 2**20)
    assert b1 > b2 > 0
    print(f"coresvp selftest ok: Kyber512 b={lwe_primal_blocksize(512, 512, 3329, math.sqrt(1.5))}, "
          f"Kyber768 b={lwe_primal_blocksize(768, 768, 3329, 1.0)}")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
