#!/usr/bin/env python3
"""Proof-size model: Plonky3's hiding layout against leaner zero-knowledge layouts.

    python3 lean_model.py sweep   # solves query counts (results/solves.json), then selects
    python3 lean_model.py select  # re-selects the frontier from results/solves.json
    python3 lean_model.py tables  # prints the comparison tables

Builds on experiment 10's model (model10.py, unchanged): same designs, flat bytes,
expected multiproof sizes, prover projection and gas estimate. What differs is the
committed layout, per variant:

  baseline      Plonky3 0d80373 uni-stark + HidingFriPcs: trace doubled with random
                rows, a separate randomizer tree, `ext` random codewords on every
                matrix, one salt per matrix, 2·next_pow2(d) quotient chunks.
  salt-per-leaf one salt per Merkle leaf instead of per matrix.
  one-mask      + no per-matrix random codewords; the randomizer R is the only FRI
                mask and is committed in the quotient tree (same transcript round).
  lean          + no doubling: the last r_T trace rows are random and the constraints
                are divided by Z_H / Z_S (S: those rows and the one before), so the
                workload gets n - r_T - 1 rows and every committed polynomial has
                degree < n; the quotient is split by powers of X into d chunks of
                degree < n with telescoping masks; R is opened at zeta.
  lean-next     + the next row opened only for the columns read there (fraction f).
  *-d25         baseline and lean at the 100-bit profile with 25-byte Merkle digests.

Prover time and memory are fitted to real proofs of frontier configurations (native and
wasm32 under V8): a cost per committed element plus a cost per Merkle-tree row. Budgets:
avg_10s / avg_15s (an average modern device, below) and experiment 10's M3 Max budgets;
`cheapest_*` keys pick the lowest estimated withdrawal gas within a budget.

Query counts come from Plonky3's proven report via `lean-fri queries`. The lean
layouts run it at the true trace height with their own chunk and batch counts and
one extra constraint degree for Z_S, and the chunk count rounded up to a power of two
for the DEEP-ALI term (prover/src/stark.rs, QueryRequest::report).
"""

from __future__ import annotations

import itertools
import json
import math
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import model10 as m10  # noqa: E402

PROVER = os.environ.get("LEAN_FRI", os.path.join(HERE, "prover", "target", "release", "lean-fri"))
OUT = os.path.join(HERE, "results", "lean_model.json")

ELEMENT, DIGEST, SALT = m10.ELEMENT, m10.DIGEST, m10.SALT
VARIANTS = ["baseline", "salt-per-leaf", "one-mask", "lean", "lean-next"]
# Truncated Keccak-256 digests for the 100-bit profile: 200 bits keep 100-bit collision
# resistance, which Plonky3's report takes as one more term of its minimum. These reuse
# the query counts solved for their full-digest variant.
DIGEST_100 = 25
SHORT_DIGEST = {"baseline": "baseline-d25", "lean": "lean-d25"}

# Prover memory, fitted to the peak memory of 12 real proofs on the frontier (native
# peak RSS, which matched WASM linear memory under V8 to within 1%): bytes per committed
# element plus bytes per row of each Merkle tree (digests, salts, opening scratch).
# Worst fit error 4.5%, so the cap leaves that margin under 4 GiB of wasm32 memory.
MEM_PER_ELEMENT = 4.82
MEM_PER_TREE_ROW = 88.8
MEM_CAP = m10.WASM32_BYTES / 1.045


# Single-thread prover time, fitted the same way to 10 of those proofs run as wasm32 under
# V8 (Node 22) on the box: worst fit error 9.1%. The per-element term matches experiment
# 04's M3 Max Chromium figure (47.2 ns, on a matrix too wide for per-row costs to show).
NS_PER_ELEMENT = 46.9e-9
NS_PER_TREE_ROW = 519e-9
# An average modern device (MacBook Air, iPhone 17, recent Galaxy) runs single-thread WASM
# about as fast as an M3 Max core and has 2-4 performance cores: assume the low end of
# experiment 03's measured 8-thread speedup, 2.8x, for proving and grinding alike.
AVG_SPEEDUP = 2.8
AVG_BUDGETS = {"avg_10s": 10.0, "avg_15s": 15.0}
# HidingFriVerifier folds with arity 2, 4 or 8: `*_a8` keys keep to those.
VERIFIER_MAX_LOG_ARITY = 3
SOLVES = os.path.join(HERE, "results", "solves.json")


def memory_bytes(sz: dict) -> float:
    return MEM_PER_ELEMENT * sz["committed_elements"] + MEM_PER_TREE_ROW * sz["tree_rows"]


def projection(sz: dict, pow_: int, side: int, commit: int) -> dict:
    proj = m10.projection(sz, {"pow_bits": pow_, "side_pow_bits": side, "commit_pow_bits": commit})
    base_1t = NS_PER_ELEMENT * sz["committed_elements"] + NS_PER_TREE_ROW * sz["tree_rows"]
    hashes = proj["grinding_hashes"]
    grind_1t, grind_8t = hashes / m10.HASHES_1T, hashes / m10.HASHES_8T
    proj["chromium_1t_s"] = base_1t + grind_1t
    proj["chromium_8t_s"] = [base_1t / m10.SPEEDUP_8T[0] + grind_8t, base_1t / m10.SPEEDUP_8T[1] + grind_8t]
    proj["avg_device_s"] = (base_1t + grind_1t) / AVG_SPEEDUP
    proj["memory_bytes"] = memory_bytes(sz)
    return proj


def within(proj: dict, seconds: float, case: int) -> bool:
    return proj["chromium_8t_s"][case] <= seconds and proj["memory_bytes"] <= MEM_CAP


def within_avg(proj: dict, seconds: float) -> bool:
    return proj["avg_device_s"] <= seconds and proj["memory_bytes"] <= MEM_CAP
NEXT_FRACTION = 0.5  # lean-next: share of trace columns read on the next row (assumption)

PROFILES = [("128", 5), ("100", 5)]  # KoalaBear⁵ for both, as the repo's verifier
LOG_HEIGHTS = range(11, 16)
LOG_BLOWUPS = range(3, 11)  # relative to the committed degree: 2n (baseline) or n (lean)
POW_BITS = (20, 22, 24, 26, 28)
SIDE_AND_COMMIT = {5: [(24, 20)], 4: [(24, 20)], 8: [(0, 0)]}
ARITIES = (2, 3, 4, 5)
FOLD_BITS_BELOW = range(0, 11)  # final polynomial ~ 2^j coefficients
CAPS = range(0, 5)


def masks(q: int, ext: int) -> tuple[int, int]:
    """Random coefficients per masked column: Plonky3's conservative hiding budget
    2·(queries + ext·points) (HidingFriPcs::check_hiding_budget), for the trace and
    lookup columns (2 points) and for each quotient chunk's telescoping mask (1 point)."""
    return 2 * (q + 2 * ext), 2 * (q + ext)


def lean_shape(design: dict, h: int, ext: int, q: int) -> dict:
    """Width, random rows and quotient chunks of the lean layout at height 2^h.

    The workload fills n - r_T - 1 rows. q(X) = C(T)·Z_S / Z_H has degree
    < (d - 1)·n + |S| with |S| = r_T + 1. Chunks q_j (deg < M = n - r_q) are masked as
    q_j' = q_j - s_j + X^M s_{j+1} (deg s_j < r_q), so every q_j' has degree < n."""
    n, d = 2**h, design["degree"]
    r_t, r_q = masks(q, ext)
    usable = n - r_t - 1
    width = math.ceil(m10.PERMUTATIONS * design["cells"] / usable) if usable > 0 else 10**9
    deg_q = (d - 1) * n + r_t + 1
    chunks = math.ceil(deg_q / (n - r_q))
    return {"width": width, "random_rows": r_t, "quotient_masks": r_q, "chunks": chunks}


def layout(variant: str, design: dict, width: int, h: int, ext: int, q: int, chunks: int = 2) -> dict:
    """Committed trees: matrices (base columns, opening points) and salts per opened row."""
    aux, d = design["aux"], design["degree"]
    if variant in ("baseline", "salt-per-leaf"):
        r = ext
        trees = [
            {"name": "random", "mats": [(ext + r, 1)]},
            {"name": "trace", "mats": [(width + r, 2)]},
        ]
        if aux:
            trees.append({"name": "lookup", "mats": [(aux * ext + r, 2)]})
        trees.append({"name": "quotient", "mats": [(ext + r, 1)] * m10.quotient_chunks(d)})
        for t in trees:
            t["salts"] = len(t["mats"]) if variant == "baseline" else 1
        return {"trees": trees, "log_degree": h + 1, "degree": 2 ** (h + 1)}
    if variant == "one-mask":
        trees = [{"name": "trace", "mats": [(width, 2)], "salts": 1}]
        if aux:
            trees.append({"name": "lookup", "mats": [(aux * ext, 2)], "salts": 1})
        trees.append({"name": "quotient+R", "mats": [(ext, 1)] * m10.quotient_chunks(d) + [(ext, 1)], "salts": 1})
        return {"trees": trees, "log_degree": h + 1, "degree": 2 ** (h + 1)}
    # lean, lean-next: `width` is ignored; the workload is refitted around the random rows.
    ls = lean_shape(design, h, ext, q)
    width = ls["width"]
    nxt = width if variant == "lean" else math.ceil(width * NEXT_FRACTION)
    mats = [(nxt, 2)] + ([(width - nxt, 1)] if width > nxt else [])
    trees = [{"name": "trace", "mats": mats, "salts": 1}]
    if aux:
        trees.append({"name": "lookup", "mats": [(aux * ext, 2)], "salts": 1})
    # Quotient chunks and R, each opened at zeta.
    trees.append({"name": "quotient+R", "mats": [(ext, 1)] * ls["chunks"] + [(ext, 1)], "salts": 1})
    return {"trees": trees, "log_degree": h, "degree": 2**h, "width": width, "lean": ls}


def fri_shape(lay: dict, log_lde: int, fold_bits: int) -> tuple[int, int]:
    """(D, L): FRI degree bound D = L·2^k ≥ the layout's degree, final polynomial L."""
    L = math.ceil(lay["degree"] / 2**fold_bits)
    return L * 2**fold_bits, L


def batched(lay: dict) -> int:
    return sum(w * p for t in lay["trees"] for (w, p) in t["mats"])


def size(lay: dict, ext: int, q: int, log_lde: int, fold_bits: int, max_log_arity: int, cap: int,
         digest: int = DIGEST) -> dict:
    part: dict[str, float] = {}
    trees = lay["trees"]
    for t in trees:
        part[f"{t['name']} rows"] = q * sum(w for w, _ in t["mats"]) * ELEMENT
    part["salts"] = sum(q * t["salts"] * SALT for t in trees) * ELEMENT
    part["input paths"] = len(trees) * m10.siblings_expected(q, log_lde, cap) * digest
    rounds = m10.arities(fold_bits, max_log_arity)
    depth, sib, salt, path, codewords = log_lde, 0, 0, 0.0, 0
    for i, ar in enumerate(rounds):
        depth -= ar
        sib += q * (2**ar - 1) * ext * ELEMENT
        salt += q * SALT * ELEMENT
        path += m10.siblings_expected(q, depth, min(cap, depth)) * digest
        if i < len(rounds) - 1:
            codewords += ext * 2**depth
    part["fri siblings"], part["fri salts"], part["fri paths"] = sib, salt, path
    ood = batched(lay)
    part["out-of-domain values"] = ood * ext * ELEMENT
    part["commitments"] = (len(trees) + len(rounds)) * 2**cap * digest
    _, L = fri_shape(lay, log_lde, fold_bits)
    part["final polynomial"] = L * ext * ELEMENT
    part["proof-of-work witnesses"] = (3 + len(rounds)) * ELEMENT
    part["degree bits"] = 8
    committed = sum(w for t in trees for (w, _) in t["mats"]) * 2**log_lde
    return {
        "bytes": sum(part.values()),
        "parts": part,
        "rounds": rounds,
        "final_poly_len": L,
        "trees": [t["name"] for t in trees],
        "ood_values": ood,
        "committed_elements": committed + codewords,
        "preprocessed_elements": 0,
        "tree_rows": len(trees) * 2**log_lde,
        "digest_bytes": digest,
    }


def gas(sz: dict, lay: dict, ext: int, design: dict, width: int, q: int, log_lde: int, fold_bits: int,
        max_log_arity: int, cap: int) -> dict:
    """Experiment 10's estimates (calldata floor, scaled, kernels) on this layout."""
    nbytes = sz["bytes"]
    z = m10.zero_bytes(sz)
    nz = nbytes - z
    floor = m10.TX_BASE + 40 * nz + 10 * z
    calldata = 16 * nz + 4 * z
    rest = [m10.QP_WITHDRAWAL_GAS - m10.QP_VERIFIER_GAS - m10.TX_BASE - 16 * x for x in reversed(m10.QP_PROOF_BYTES)]
    scaled = [nbytes * m10.QP_VERIFIER_GAS / x for x in reversed(m10.QP_PROOF_BYTES)]
    k = m10.KERNELS[ext]
    trees = lay["trees"]
    part = {}
    part["leaf hashes"] = sum(q * (sum(w for w, _ in t["mats"]) + SALT * t["salts"]) for t in trees) * m10.LEAF_PER_ELEMENT
    part["input paths"] = len(trees) * m10.compressions_expected(q, log_lde, cap) * m10.MERKLE_STEP
    cols_pts = sum(w * p for t in trees for (w, p) in t["mats"])
    mats_pts = sum(p for t in trees for (_, p) in t["mats"])
    part["DEEP quotients"] = q * (cols_pts * (k["mul_base"] + k["add"]) + mats_pts * (k["mul"] + k["add"]) + 3 * k["mul"])
    fri_work, depth = 0.0, log_lde
    for ar in m10.arities(fold_bits, max_log_arity):
        depth -= ar
        fri_work += q * ((2**ar - 1) * k["load"] + (2**ar * ext + SALT) * m10.LEAF_PER_ELEMENT)
        fri_work += m10.compressions_expected(q, depth, min(cap, depth)) * m10.MERKLE_STEP
        fri_work += q * (2**ar - 1) * (k["mul"] + 2 * k["add"] + k["mul_base"])
    part["FRI rounds"] = fri_work
    part["final polynomial"] = q * sz["final_poly_len"] * (k["mul"] + k["add"])
    part["out-of-domain values"] = sz["ood_values"] * (k["load"] + k["mul"] + k["add"])
    part["constraints at the out-of-domain point"] = width * (design["degree"] + 1) * k["mul"]
    kernels = sum(part.values())
    return {
        "calldata_floor": round(floor),
        "verifier_scaled": [round(x) for x in scaled],
        "verifier_kernels": round(kernels),
        "withdrawal_scaled": [round(max(floor, m10.TX_BASE + calldata + s + r)) for s, r in zip(scaled, rest)],
        "withdrawal_kernels": [round(max(floor, m10.TX_BASE + calldata + kernels + r)) for r in rest],
    }


def request(variant, design, h, width, ext, target, b, pow_, side, commit, a, fold_bits, q_guess):
    """A query request. Lean layouts depend on the query count through their masks,
    so they are solved at a guess and re-solved until the count is a fixed point."""
    base = {
        "log_height": h,
        "width": width + design["aux"] * ext,
        "preprocessed_width": 0,
        "degree": design["degree"],
        "constraints": width,
        "ext": ext,
        "log_blowup": b,
        "pow_bits": pow_,
        "side_pow_bits": side,
        "commit_pow_bits": commit,
        "max_log_arity": a,
        "target": float(target),
    }
    if variant in ("baseline",):
        base["log_final_poly_len"] = h + 1 - fold_bits
        return base
    lay = layout(variant, design, width, h, ext, q_guess)
    base["log_final_poly_len"] = lay["log_degree"] - fold_bits
    if variant in ("salt-per-leaf",):
        return base
    if variant == "one-mask":
        # Still doubled: the report's trace length is 2n. Encode by height + 1.
        base["log_height"] = h + 1
        base["lean"] = {"quotient_chunks": m10.quotient_chunks(design["degree"]), "batched": batched(lay)}
        return base
    w = lay["width"]
    base["width"] = w + design["aux"] * ext
    base["constraints"] = w
    # Plonky3's DEEP-ALI term takes a power-of-two chunk count c and charges (c + 1)·n;
    # rounding the d chunks up only raises that charge.
    chunks = 1 << (lay["lean"]["chunks"] - 1).bit_length()
    base["lean"] = {"quotient_chunks": chunks, "batched": batched(lay), "random_rows": True}
    return base


def solve(requests: list[dict]) -> list[dict]:
    if not os.path.exists(PROVER):
        sys.exit(f"{PROVER} is missing")
    cpus = int(os.environ.get("RAYON_NUM_THREADS", os.cpu_count() or 4))
    chunk = max(1, len(requests) // (4 * cpus) + 1)
    batches = [requests[i : i + chunk] for i in range(0, len(requests), chunk)]

    def run(batch):
        text = "\n".join(json.dumps(r) for r in batch)
        out = subprocess.run([PROVER, "queries"], input=text, capture_output=True, text=True, check=True).stdout
        return [json.loads(line) for line in out.splitlines()]

    with ThreadPoolExecutor(max_workers=cpus) as pool:
        return [a for b in pool.map(run, batches) for a in b]


def sweep() -> None:
    grid = []
    for name, design in m10.DESIGNS.items():
        for h in LOG_HEIGHTS:
            width = m10.width_for(design, h)
            if width < 2 * design["degree"] or width > 1024:
                continue
            for (target, ext) in PROFILES:
                for variant, b, pow_, a, j in itertools.product(VARIANTS, LOG_BLOWUPS, POW_BITS, ARITIES, FOLD_BITS_BELOW):
                    log_deg = h + 1 if variant in ("baseline", "salt-per-leaf", "one-mask") else h
                    fold_bits = log_deg - j
                    if fold_bits < 1:
                        continue
                    for side, commit in SIDE_AND_COMMIT[ext]:
                        grid.append((variant, name, h, width, ext, target, b, pow_, side, commit, a, fold_bits))
    # Lean layouts' masks (hence D) depend on the query count: re-solve until the
    # count used to size the masks is the count the report returns.
    used = [40] * len(grid)
    answers: list = [None] * len(grid)
    idx = list(range(len(grid)))
    for it in range(5):
        res = solve([request(grid[i][0], m10.DESIGNS[grid[i][1]], *grid[i][2:], used[i]) for i in idx])
        nxt = []
        for i, r in zip(idx, res):
            answers[i] = r
            q = r["num_queries"]
            if grid[i][0].startswith("lean") and q is not None and q != used[i]:
                used[i] = q
                nxt.append(i)
        print(f"pass {it}: solved {len(idx)}, {len(nxt)} to re-solve", file=sys.stderr)
        idx = nxt
        if not idx:
            break
    # A count that never settled is dropped rather than trusted.
    for i in idx:
        answers[i] = {"num_queries": None}
    os.makedirs(os.path.dirname(SOLVES), exist_ok=True)
    with open(SOLVES, "w") as f:
        json.dump({"grid": grid, "answers": answers}, f)
    select()


def select() -> None:
    """Pick the frontier from the solved query counts (cheap: rerun after changing a budget)."""
    data = json.load(open(SOLVES))
    grid = [tuple(g) for g in data["grid"]]
    answers = data["answers"]
    best: dict = {}

    def offer(key, c, value):
        if key not in best or value < best[key][0]:
            best[key] = (value, c)

    for g, ans in zip(grid, answers):
        variant, name, h, width, ext, target, b, pow_, side, commit, a, fold_bits = g
        q = ans["num_queries"]
        if q is None:
            continue
        design = m10.DESIGNS[name]
        lay = layout(variant, design, width, h, ext, q)
        width = lay.get("width", width)
        log_lde = lay["log_degree"] + b
        rounds = m10.arities(fold_bits, a)
        for cap in CAPS:
            if cap > log_lde - sum(rounds):
                continue
            sz = size(lay, ext, q, log_lde, fold_bits, a, cap)
            proj = projection(sz, pow_, side, commit)
            fri = {"log_blowup": b, "num_queries": q, "pow_bits": pow_, "side_pow_bits": side,
                   "commit_pow_bits": commit, "max_log_arity": a, "fold_bits": fold_bits, "cap_height": cap,
                   "final_poly_len": sz["final_poly_len"]}
            c = {"variant": variant, "design": name, "profile": target, "ext": ext, "log_height": h, "width": width,
                 "log_lde": log_lde, "fri": fri, "proven_bits": round(ans["proven_bits"], 3), "regime": ans["regime"],
                 "binding_term": ans["binding_term"], "size": sz, "projection": proj}
            versions = [(variant, c)]
            if target == "100" and variant in SHORT_DIGEST:
                sz25 = size(lay, ext, q, log_lde, fold_bits, a, cap, digest=DIGEST_100)
                versions.append((SHORT_DIGEST[variant], dict(c, variant=SHORT_DIGEST[variant], size=sz25)))
            for v, cv in versions:
                szv = cv["size"]
                for budget, (seconds, case, max_pow) in m10.BUDGETS.items():
                    if max(pow_, side, commit) <= max_pow and within(proj, seconds, case):
                        offer((budget, v, name, target), cv, szv["bytes"])
                g = None
                if within(proj, m10.TARGET_S, 0):
                    g = gas(szv, lay, ext, design, width, q, log_lde, fold_bits, a, cap)
                    offer(("cheapest", v, name, target), dict(cv, gas=g), g["withdrawal_kernels"][1])
                for budget, seconds in AVG_BUDGETS.items():
                    if within_avg(proj, seconds):
                        offer((budget, v, name, target), cv, szv["bytes"])
                        if a <= VERIFIER_MAX_LOG_ARITY:
                            offer((f"{budget}_a8", v, name, target), cv, szv["bytes"])
                        g = g or gas(szv, lay, ext, design, width, q, log_lde, fold_bits, a, cap)
                        offer((f"cheapest_{budget}", v, name, target), dict(cv, gas=g), g["withdrawal_kernels"][1])

    out = []
    for key, (value, c) in sorted(best.items()):
        c = dict(c)
        c["key"] = list(key)
        c["size"] = dict(c["size"], parts={k: round(v) for k, v in c["size"]["parts"].items()}, bytes=round(c["size"]["bytes"]))
        out.append(c)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump({"variants": VARIANTS + list(SHORT_DIGEST.values()), "next_fraction": NEXT_FRACTION, "best": out}, f, indent=1)
    print(f"wrote {OUT}: {len(out)} entries", file=sys.stderr)


def tables() -> None:
    variants = VARIANTS + list(SHORT_DIGEST.values())
    data = json.load(open(OUT))
    rows = {}
    for c in data["best"]:
        rows[tuple(c["key"])] = c
    for budget in ["avg_15s", "avg_15s_a8", "avg_10s", "within_10s_optimistic", "within_10s_conservative", "within_5s_optimistic",
                   "within_10s_optimistic_24_bits"]:
        print(f"\n### {budget}\n")
        print("| Design | Profile | " + " | ".join(variants) + " |")
        print("|---|---|" + "---:|" * len(variants))
        for name in m10.DESIGNS:
            for target, _ in PROFILES:
                cells = []
                for v in variants:
                    c = rows.get((budget, v, name, target))
                    if not c:
                        cells.append("—")
                        continue
                    f = c["fri"]
                    cells.append(f"{c['size']['bytes']/1000:.1f} KB (2^{c['log_height']}, 1/{2**f['log_blowup']}, {f['num_queries']}q, {f['pow_bits']}b)")
                print(f"| `{name}` | {target} | " + " | ".join(cells) + " |")
    print("\n### Parts, 15 s on an average device\n")
    for name in m10.DESIGNS:
        for target, _ in PROFILES:
            print(f"\n{name} @ {target}")
            for v in variants:
                c = rows.get(("avg_15s", v, name, target))
                if c:
                    p = c["projection"]
                    print(f"  {v:14s} {c['size']['bytes']/1000:7.1f} KB  rounds={c['size']['rounds']} L={c['fri']['final_poly_len']} cap={c['fri']['cap_height']} "
                          f"avg={p['avg_device_s']:.1f}s t8={p['chromium_8t_s'][0]:.1f}-{p['chromium_8t_s'][1]:.1f}s mem={p['memory_bytes']/2**30:.2f}GiB  "
                          + ", ".join(f"{k}={v/1000:.1f}" for k, v in c["size"]["parts"].items() if v > 0))
    for key, label in [("cheapest_avg_15s", "15 s on an average device"), ("cheapest_avg_10s", "10 s on an average device"),
                       ("cheapest", "10 s optimistic, M3 Max")]:
      print(f"\n### Cheapest gas within {label}\n")
      for name in m10.DESIGNS:
        for target, _ in PROFILES:
            for v in variants:
                c = rows.get((key, v, name, target))
                if c:
                    g = c["gas"]
                    print(f"  {name:20s} {target} {v:14s} avg {c['projection']['avg_device_s']:4.1f}s {c['size']['bytes']/1000:6.1f} KB  kernels-withdrawal {g['withdrawal_kernels'][0]/1e6:.2f}-{g['withdrawal_kernels'][1]/1e6:.2f}M  scaled {g['withdrawal_scaled'][0]/1e6:.2f}-{g['withdrawal_scaled'][1]/1e6:.2f}M floor {g['calldata_floor']/1e6:.2f}M")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "tables"
    {"sweep": sweep, "select": select, "tables": tables}[cmd]()
