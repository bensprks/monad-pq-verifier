#!/usr/bin/env python3
"""Cross-check model/coresvp.py with the lattice estimator (malb/lattice-estimator).

Runs inside a container with SageMath; pass the estimator checkout as argv[1] and the output JSON
path as argv[2]. Cost models: ADPS16 core-SVP, classical (0.292 b) and quantum (0.265 b), the same
convention as coresvp.py; plus the estimator's default model (MATZOV) for reference.
"""
import json
import sys

sys.path.insert(0, sys.argv[1])
from estimator import LWE, SIS, RC, schemes  # noqa: E402
from estimator.reduction import ADPS16  # noqa: E402
from sage.all import ZZ, log, oo, sqrt  # noqa: E402


def l2(x):
    return float(log(x, 2))


out = {}
for name, params in (("Kyber512", schemes.Kyber512), ("Kyber768", schemes.Kyber768)):
    r = LWE.primal_usvp(params, red_cost_model=RC.ADPS16)
    out[f"{name}_primal_usvp_adps16"] = {"beta": int(r["beta"]), "log2_rop": l2(r["rop"])}

# Smallest Ajtai Merkle nodes found by model/ajtai_merkle.py (rows n*d, 2N columns)
nodes = {"100": {"n": 3 * 16, "m": 2 * 1392, "q": 2**29 - 1}, "128": {"n": 18 * 16, "m": 2 * 1728, "q": 2**6 - 1}}
for lam, p in nodes.items():
    for norm, bound, tag in ((2, sqrt(p["m"]), "l2"), (oo, 1, "linf")):
        P = SIS.Parameters(n=ZZ(p["n"]), q=ZZ(p["q"]), length_bound=bound, m=ZZ(p["m"]), norm=norm)
        row = {}
        for mode, model in (("classical", ADPS16(mode="classical")), ("quantum", ADPS16(mode="quantum")),
                            ("default_model", None)):
            try:
                r = SIS.lattice(P, red_cost_model=model) if model else SIS.lattice(P)
                row[mode] = {"beta": int(r["beta"]), "log2_rop": l2(r["rop"])}
            except Exception as exc:  # noqa: BLE001 - record estimator failures instead of aborting
                row[mode] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
        out[f"ajtai_node_{lam}_{tag}"] = row
        print(lam, tag, row, flush=True)

with open(sys.argv[2], "w") as fh:
    json.dump(out, fh, indent=1)
print(json.dumps(out, indent=1))
