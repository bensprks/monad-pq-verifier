#!/usr/bin/env python3
"""Projected effect of Merkle caps (`cap_height = c > 0`) on HidingFriVerifier openings.

    python3 -I cap_projection.py --model model.json --results final/results.jsonl [--trials 400] [--out cap.json]

Not a measurement: the exporter and verifier only support `cap_height = 0`. For each profile the
script simulates the pruned multiproof walk on uniformly random query sets (as Fiat-Shamir samples
them) and counts, per cap height, the sibling digests and hashes the proof and verifier would no
longer need (levels above `depth - c`) and the extra cap digests that must be committed per tree
(`2^c - 1` more 32-byte roots per input batch and per FRI round, all absorbed by the transcript).
Gas uses the fitted per-hash Merkle cost from `model.json` and Monad's calldata pricing (16 gas
per nonzero byte under standard billing, 40 under the EIP-7623 floor). The cost of absorbing the extra
cap digests into the transcript is not counted, so the projection is slightly favourable to caps.
"""
import argparse
import json
import random


def walk_counts(indices, depth, cap):
    """(siblings, hashes) of the pruned walk from the leaves up to level `depth - cap`."""
    f = sorted(set(indices))
    sibs = hashes = 0
    for _ in range(depth - cap):
        nxt = []
        i = 0
        while i < len(f):
            if f[i] % 2 == 0 and i + 1 < len(f) and f[i + 1] == f[i] + 1:
                i += 2
            else:
                sibs += 1
                i += 1
            nxt.append(f[i - 1] >> 1)
        hashes += len(nxt)
        f = sorted(set(nxt))
    return sibs, hashes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--results", required=True, help="gasbench.py results.jsonl (one record per profile)")
    ap.add_argument("--trials", type=int, default=400)
    ap.add_argument("--out", default=None)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    model = json.load(open(a.model))
    m = model["components"]["merkle"]
    per_hash = m["coef"][m["features"].index("merkle_hashes")]
    rng = random.Random(7)
    out = []
    for line in open(a.results):
        if not line.strip():
            continue
        c = json.loads(line)
        cfg = c["config"]
        nq = cfg["num_queries"]
        h = cfg["log_trace_height"] + 1 + cfg["log_blowup"]
        trees = [h] * len(cfg["public_widths"])
        cur = h
        for k in cfg["log_arities"]:
            cur -= k
            trees.append(cur)
        caps = [c for c in range(0, 9) if c <= min(trees)]
        sib = [0.0] * len(caps)
        hs = [0.0] * len(caps)
        for _ in range(a.trials):  # same query sets for every cap height (common random numbers)
            idx = [rng.randrange(1 << h) for _ in range(nq)]
            shift = 0
            for t, d in enumerate(trees):
                if t >= len(cfg["public_widths"]):
                    shift += cfg["log_arities"][t - len(cfg["public_widths"])]
                leaves = [i >> shift for i in idx]
                for j, cap in enumerate(caps):
                    s_, x_ = walk_counts(leaves, d, cap)
                    sib[j] += s_ / a.trials
                    hs[j] += x_ / a.trials
        best = None
        for j, cap in enumerate(caps):
            extra_roots = len(trees) * ((1 << cap) - 1)
            d_bytes = 32 * ((sib[j] - sib[0]) + extra_roots)
            d_hash_gas = per_hash * (hs[j] - hs[0])
            row = {"name": c["name"], "cap_height": cap, "siblings": sib[j], "hashes": hs[j],
                   "extra_cap_digests": extra_roots, "delta_calldata_bytes": d_bytes,
                   "delta_exec_gas_merkle": d_hash_gas, "delta_charged_standard": d_hash_gas + 16 * d_bytes,
                   "delta_charged_floor": 40 * d_bytes,
                   # Merkle gas per hash at which this cap height would break even under standard billing.
                   "breakeven_gas_per_hash": (16 * d_bytes / (hs[0] - hs[j])) if hs[j] < hs[0] else None}
            out.append(row)
            if best is None or row["delta_charged_standard"] < best["delta_charged_standard"]:
                best = row
            if a.verbose:
                print(f"{c['name']:46s} cap {cap}  siblings {sib[j]:7.1f}  hashes {hs[j]:7.1f}  extra digests "
                      f"{extra_roots:4d}  d_bytes {d_bytes:+8.0f}  d_exec {d_hash_gas:+9.0f}  "
                      f"d_charged std {row['delta_charged_standard']:+9.0f}  floor {row['delta_charged_floor']:+9.0f}")
        c1 = out[-len(caps) + 1] if len(caps) > 1 else None
        c4 = next((r for r in out[-len(caps):] if r["cap_height"] == 4), None)
        print(f"{c['name']:46s} best cap {best['cap_height']}  "
              + (f"cap1 {c1['delta_charged_standard']:+8.0f}  " if c1 else "")
              + (f"cap4 {c4['delta_charged_standard']:+8.0f} (exec {c4['delta_exec_gas_merkle']:+8.0f}, "
                 f"bytes {c4['delta_calldata_bytes']:+6.0f}, break-even {c4['breakeven_gas_per_hash']:.0f} gas/hash)"
                 if c4 else ""))
    if a.out:
        json.dump(out, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
