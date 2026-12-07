"""Soundness of hiding WHIR under ePrint 2026/391's own theorem, and the formulas behind it.

Two analyses of the same schedules:

- Plonky3's: `HidingWhirPcs` uses a different mask code for each kind of mask (sumcheck masks,
  and one code per code-switch), and Plonky3 bounds its base case by multiplying one list per
  mask group. That figure is read from Plonky3's report; nothing here recomputes it.
- The paper's: Theorem 10.2 of 2026/391 (PDF p.62-63), with Theorem 6.2 (p.37) for the last
  sumcheck and Lemma 7.4 (p.45) for the base case, applies to a protocol in which every mask
  lies in one mask code C_zk whose message length is at least every source's randomness length.
  `paper_terms` evaluates every round-by-round error of that protocol on the schedule Plonky3
  derived, with the coding bounds below.

Coding bounds, all for Reed-Solomon codes in the proven Johnson regime, as Plonky3 uses them:
- proximity radius 1 - delta = sqrt(rho) + eta with eta = sqrt(rho)/20, list size 1/(2 eta sqrt(rho))
  = 10/rho (Johnson bound);
- mutual correlated agreement on lines: at most 8 n (m + 1/2)^3 / (3 rho_minus) exceptional
  challenges with m = 10 and rho_minus = (k - 1)/n (DKT26 Theorem 5.12, Appendix B.1-B.2), as
  Plonky3's `johnson_exceptional_line_count_log2`;
- the list of a K-interleaved code is at most min(L^K, binomial(b + r, r) L^r)
  (2026/391 Lemma 3.13, from GGR11), as Plonky3's `interleaved_list_bits`;
- MCA of a K-interleaved code is at most K times the base code's (2026/391 Lemma 3.15).

Plonky3 evaluates these at the next power-of-two dimension (`dyadic=True`). The paper's codes are
Reed-Solomon codes of any dimension, and every bound above holds at the exact rate, so the paper
analysis uses the exact dimension (message plus randomness). Tests check the dyadic forms against
Plonky3's own numbers.
"""

from __future__ import annotations

import copy
import math

LOG2_10_5 = math.log2(10.5)


def log2_binomial(n: int, k: int) -> float:
    return math.log2(math.comb(n, k))


def log2_sum(bits_list: list[float]) -> float:
    """-log2 of the sum of errors 2^-b."""
    return -math.log2(sum(2.0 ** -b for b in bits_list))


def rate(dimension: int, domain: int, dyadic: bool) -> float:
    d = 1 << (dimension - 1).bit_length() if dyadic else dimension
    return d / domain


def one_minus_delta(rho: float) -> float:
    """1 - delta at the Johnson-regime radius delta = 1 - sqrt(rho) - sqrt(rho)/20."""
    return 1.05 * math.sqrt(rho)


def list_bits(rho: float) -> float:
    """log2 of the Johnson list size 1/(2 eta sqrt(rho)) = 10/rho."""
    return math.log2(10.0 / rho)


def interleaved_list_bits(rho: float, width: int) -> float:
    """log2 |Lambda(C^{=width}, delta)|: 2026/391 Lemma 3.13 or L^width, whichever is smaller."""
    base = list_bits(rho)
    if width == 1:
        return base
    omd = one_minus_delta(rho)
    gap = omd - rho
    b = math.ceil((1.0 - omd) / gap)
    r = math.ceil(math.log2((1.0 - rho) / gap))
    return min(width * base, log2_binomial(b + r, r) + r * base)


def mca_count_bits(dimension: int, domain: int, dyadic: bool) -> float:
    """log2 of DKT26's exceptional line count at m = 10, for RS[domain, dimension]."""
    k = 1 << (dimension - 1).bit_length() if dyadic else dimension
    rho_minus = (k - 1) / domain
    return 3.0 + math.log2(domain) + 3.0 * LOG2_10_5 - math.log2(3.0) - math.log2(rho_minus)


def query_bits(rho: float, queries: int) -> float:
    return -queries * math.log2(one_minus_delta(rho))


class Code:
    """RS[domain, message + randomness], one lane of an interleaved oracle."""

    def __init__(self, message: int, randomness: int, domain: int):
        self.message, self.randomness, self.domain = message, randomness, domain
        self.dimension = message + randomness
        self.rho = self.dimension / domain

    def lst(self, width: int = 1) -> float:
        return interleaved_list_bits(self.rho, width)

    def mca(self, field_bits: int, width: int = 1) -> float:
        """Error bits of MCA for the width-interleaved code (Lemma 3.15: width x the base)."""
        return field_bits - mca_count_bits(self.dimension, self.domain, False) - math.log2(width)

    def queries(self, t: int) -> float:
        return query_bits(self.rho, t)


def mask_code(row: dict, hiding: dict) -> tuple[int, int, int]:
    """One mask code for every mask, as Theorem 10.2 requires: (message, randomness, domain).

    The message length covers every source's randomness plus its OOD answers (Theorem 10.2:
    ell_zk >= r_i; Lemma 9.3 makes the OOD zero-evader private when ell_zk - r_i >= t_ood,i), and
    the sumcheck's degree (at least 3 coefficients). The randomness is Plonky3's spot-check count,
    so the code is t_zk-query zero knowledge (Prop. 3.19). The domain is a power of two at the
    mask rate, as Plonky3 builds its mask codes.
    """
    zk = hiding["zk"]
    rounds = row["schedule"]["rounds"]
    r = zk["oracle_randomness"]
    message = max([3] + [r[j] + rounds[j]["ood_samples"] for j in range(len(rounds))])
    randomness = zk["mask_queries"]
    domain = 1 << ((message + randomness - 1).bit_length() + hiding["mask_lir"])
    return message, randomness, domain


def paper_terms(row: dict, hiding: dict, field_bits: int) -> list[tuple[str, float, int]]:
    """Every round-by-round error of the one-mask-code protocol: (name, bits before grinding, grinding bits).

    Stages follow Plonky3's schedule: oracle j has 2^{v_j} coefficients folded f_j at a time, so
    it is the 2^{f_j}-interleaving of C_j = RS[2^{v_j - f_j + lir_j}, 2^{v_j - f_j} + r_j]. Stage j
    is the masked sumcheck on C_j (Theorem 6.2 / Lemma 6.5) and, before the last oracle, the code
    switch to C_{j+1} (Lemma 9.9); the base case (Lemma 7.4) ends on the last C_j. Grinding is
    credited where Plonky3's hiding prover grinds: before each sumcheck round (folding PoW) and
    before each query round (query PoW), the batching challenge sharing its round's PoW as in
    Plonky3's query/OOD-combination term.
    """
    s = row["schedule"]
    zk = hiding["zk"]
    rounds = s["rounds"]
    folds = s["folding_schedule"]
    r = zk["oracle_randomness"]
    n_rounds = len(rounds)
    F = field_bits

    vars_ = [row["k"]] + [rd["num_variables"] for rd in rounds]
    lirs = [row["lir"]] + [rd["log_inv_rate"] for rd in rounds]
    codes = [Code(1 << (vars_[j] - folds[j]), r[j], 1 << (vars_[j] - folds[j] + lirs[j])) for j in range(n_rounds + 1)]
    fold_pow = [s["starting_folding_pow_bits"]] + [rd["folding_pow_bits"] for rd in rounds]
    zmsg, zrand, zdom = mask_code(row, hiding)
    zcode = Code(zmsg, zrand, zdom)
    log_deg_zk = math.log2(zmsg)

    terms: list[tuple[str, float, int]] = []
    masks = 0
    for j in range(n_rounds + 1):
        c, f = codes[j], folds[j]
        masks += f  # the stage's k sumcheck masks join the n carried ones (C_zk^{=n+k})
        zl = zcode.lst(masks)
        terms.append((f"stage {j}: sumcheck combination", F - c.lst(1 << f) - zl, 0))
        for h in range(1, f + 1):
            mca = c.mca(F, 1 << (f - h))
            lst = F - log_deg_zk - c.lst(1 << (f - h + 1)) - zl
            terms.append((f"stage {j}: sumcheck round {h}", log2_sum([mca, lst]), fold_pow[j]))
        if j < n_rounds:
            nxt, rd = codes[j + 1], rounds[j]
            ood = rd["ood_samples"]
            nl = nxt.lst(1 << folds[j + 1])
            # (|Lambda(C')| |Lambda(C_zk)|)^2 / 2 * eps_ood, eps_ood = ((l + l_zk)/|F|)^t_ood
            eps_ood = ood * (F - math.log2(c.message + zmsg))
            terms.append((f"switch {j}: out-of-domain ({ood})", eps_ood - 2 * (nl + zcode.lst()) + 1, 0))
            terms.append((f"switch {j}: {rd['num_queries']} queries", c.queries(rd["num_queries"]), rd["pow_bits"]))
            # |Lambda(C')| |Lambda(C_zk^{=n+1})| eps_zero, eps_zero = (t_ood + t)/|F|
            zero = F - math.log2(ood + rd["num_queries"])
            terms.append((f"switch {j}: batching", zero - nl - zcode.lst(masks + 1), rd["pow_bits"]))
            masks += 1
    last = codes[-1]
    t_n = zk["randomized_terminal"]["num_queries"]
    gamma = [last.mca(F), zcode.mca(F, masks), F - last.lst(2) - zcode.lst(2 * masks)]
    terms.append(("base: combination", log2_sum(gamma), 0))
    spot = min(last.queries(t_n), zcode.queries(zrand))
    terms.append((f"base: spot checks ({t_n} source, {zrand} mask)", spot, zk["randomized_terminal"]["pow_bits"]))
    return terms


# Each term is brought to target + MARGIN, so that about 25 terms still sum to the target.
MARGIN = 5.0


def retune(row: dict, hiding: dict, field_bits: int, target: float, pow_budget: int) -> tuple[dict, dict]:
    """Plonky3's schedule, adjusted until every term of the paper's bound can clear target + MARGIN.

    - OOD samples per code switch: the fewest that clear it (at least Plonky3's). The mask code's
      message grows with them, as Lemma 9.3 requires.
    - Queries per code switch: the fewest that clear it with the round's grinding (at least
      Plonky3's). Each source's randomness follows its query count, as zero knowledge requires.
    Rates and folding are unchanged. Grinding is applied afterwards by `paper_bound`.
    """
    row, hiding = copy.deepcopy(row), copy.deepcopy(hiding)
    rounds, zk = row["schedule"]["rounds"], hiding["zk"]

    def term(prefix: str, suffix: str = "") -> float:
        return next(b for n, b, _ in paper_terms(row, hiding, field_bits) if n.startswith(prefix) and n.endswith(suffix))

    for j, rd in enumerate(rounds):
        while rd["ood_samples"] < 8 and term(f"switch {j}: out-of-domain") < target + MARGIN:
            rd["ood_samples"] += 1
        while term(f"switch {j}:", "queries") + pow_budget < target + MARGIN:
            rd["num_queries"] += 1
            zk["oracle_randomness"][j] = rd["num_queries"]
    return row, hiding


DIGEST_BITS = 256


def quantum_bits(terms: list[tuple[str, float, int]]) -> float:
    """log2 t at which t^2 eps + t^3 / 2^d reaches 1 (CMS19 read with constants 1, as
    docs/security.md item 5), with each term's z grinding bits counted as z/2 (item 4)."""
    eps_bits = log2_sum([b + p / 2 for _, b, p in terms])
    lo, hi = 0.0, DIGEST_BITS
    for _ in range(100):
        mid = (lo + hi) / 2
        if 2.0 ** (2 * mid - eps_bits) + 2.0 ** (3 * mid - DIGEST_BITS) < 1:
            lo = mid
        else:
            hi = mid
    return lo


def paper_bound(row: dict, hiding: dict, field_bits: int, target: float, pow_budget: int) -> dict:
    """The paper's union bound on Plonky3's schedule, as scheduled and as retuned.

    As scheduled: Plonky3's OOD samples, queries and grinding. Retuned (`retune`): more OOD
    samples and queries where needed, then grinding before any challenge whose terms fall short,
    up to the schedule's per-step budget (ethSTARK Theorem 6: z bits of grinding multiply that
    round's error by 2^-z). Rates and folding are unchanged.
    """
    sched = paper_terms(row, hiding, field_bits)
    trow, thiding = retune(row, hiding, field_bits, target, pow_budget)
    tuned = []
    for name, bits, pow_bits in paper_terms(trow, thiding, field_bits):
        need = max(0, math.ceil(target + MARGIN - bits))
        tuned.append((name, bits, max(pow_bits, min(need, pow_budget))))
    msg, rnd, dom = mask_code(row, hiding)

    def summary(terms: list[tuple[str, float, int]]) -> dict:
        weakest = min(terms, key=lambda t: t[1] + t[2])
        return {
            "union_bound_bits": log2_sum([b + p for _, b, p in terms]),
            "weakest_term": weakest[0],
            "weakest_bits": weakest[1] + weakest[2],
            "max_pow_bits": max(p for _, _, p in terms),
            "quantum_bits": quantum_bits(terms),
        }

    return {
        "field_bits": field_bits,
        "mask_code": {"message_len": msg, "randomness_len": rnd, "domain_size": dom},
        "scheduled": summary(sched),
        "retuned": {
            **summary(tuned),
            "ood_samples": [rd["ood_samples"] for rd in trow["schedule"]["rounds"]],
            "queries": [rd["num_queries"] for rd in trow["schedule"]["rounds"]],
            "mask_code": dict(zip(("message_len", "randomness_len", "domain_size"), mask_code(trow, thiding))),
        },
    }
