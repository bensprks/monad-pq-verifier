#!/usr/bin/env python3
"""Writes grid.json: exporter configurations for the per-component gas model.

One-at-a-time variations around the README 100-bit profile, plus seeded random combinations
(held out to validate the fitted model). Every config keeps logLdeHeight = log_height + 1 + log_blowup <= 24
and log_blowup + log_final_poly <= logLdeHeight. The exporter supports 1 or 2 opening points per
matrix, so random draws of 3 points are clamped to 2 (after drawing, to keep the seeded sequence).
"""
import json
import random

BASE = dict(log_height=13, widths=[96, 20], points=[2, 1], max_log_arity=3, log_final_poly=2,
            log_blowup=6, queries=26, batch_pow=0, commit_pow=0, query_pow=24)


def args(c):
    return ["--log-height", c["log_height"], "--widths", ",".join(map(str, c["widths"])),
            "--points", ",".join(map(str, c["points"])), "--max-log-arity", c["max_log_arity"],
            "--log-final-poly", c["log_final_poly"], "--log-blowup", c["log_blowup"],
            "--queries", c["queries"], "--batch-pow", c["batch_pow"], "--commit-pow", c["commit_pow"],
            "--query-pow", c["query_pow"]]


def ok(c):
    lde = c["log_height"] + 1 + c["log_blowup"]
    return lde <= 24 and c["log_blowup"] + c["log_final_poly"] <= lde and len(c["widths"]) == len(c["points"])


out = []


def add(tag, **kw):
    c = dict(BASE, **kw)
    if ok(c):
        out.append({"name": f"grid-{tag}", "seeds": 1, "args": args(c), "params": c})


add("base")
for q in (8, 16, 36, 48, 64):
    add(f"q{q}", queries=q)
for a in (1, 2):
    add(f"arity{a}", max_log_arity=a)
for w, p in (([8], [1]), ([32], [1]), ([96], [2]), ([200, 20], [2, 1]), ([400, 20], [2, 1]),
             ([96, 20, 50], [2, 1, 1]), ([5, 155, 10, 75], [1, 2, 2, 1])):
    add("w" + "-".join(map(str, w)), widths=w, points=p)
for p in ([1, 1], [1, 2], [2, 2]):
    add("p" + "-".join(map(str, p)), points=p)
add("p2-2-w200", points=[2, 2], widths=[200, 20])
for h in (10, 12, 14, 16):
    add(f"h{h}", log_height=h)
for f in (0, 4, 6, 8):
    add(f"fp{f}", log_final_poly=f)
for b in (1, 2, 3, 4, 5, 8):
    add(f"blowup{b}", log_blowup=b)
add("pow24-20-24", batch_pow=24, commit_pow=20, query_pow=24)

rng = random.Random(16)
k = 0
while k < 16:
    c = dict(BASE)
    c["log_height"] = rng.choice([10, 12, 13, 14, 15, 16])
    c["log_blowup"] = rng.choice([1, 2, 3, 4, 5, 6, 7])
    c["log_final_poly"] = rng.choice([0, 2, 3, 4, 6, 8])
    c["max_log_arity"] = rng.choice([1, 2, 3, 3])
    c["queries"] = rng.choice([12, 20, 26, 32, 40, 56])
    nb = rng.choice([1, 2, 3, 4])
    c["widths"] = [rng.choice([5, 10, 20, 47, 96, 155, 200]) for _ in range(nb)]
    c["points"] = [min(2, rng.choice([1, 1, 2, 3])) for _ in range(nb)]
    if ok(c):
        out.append({"name": f"grid-rand{k:02d}", "seeds": 1, "args": args(c), "params": c, "holdout": True})
        k += 1
json.dump(out, open("grid.json", "w"), indent=1)
print(len(out), "configs")
