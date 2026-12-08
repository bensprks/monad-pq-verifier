#!/usr/bin/env python3
"""Model error outside the calibrated range, and the all-Poseidon2 picks with that error.

Measured inputs are the 2^6-row `UniStarkVerifier` test openings (`fib_test`, `mix_test`:
`HidingFriPcs`, blowup 4, 8 queries, max arity 8, final polynomial 4, 10 proofs each on
`anvil --network monad`). Stark-side execution is the measured one, so the comparison isolates the
PCS and calldata parts of the model.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fit_model  # noqa: E402
import model as m  # noqa: E402

FRI = {"log_blowup": 2, "max_log_arity": 3, "log_final_poly_len": 2}
# name: width, degree, constraints, measured (plain PCS exec, stark-side exec, proof bytes,
# calldata bytes max, charged gas max)
MEASURED = {
    "fib_test": (2, 2, 5, (743_785, 69_485, 10_606, 11_972, 1_030_970)),
    "mix_test": (6, 3, 11, (1_024_132, 116_543, 14_350, 14_916, 1_398_226)),
}
TPB = m.PCS_MODEL["tokens_per_calldata_byte"]


def main():
    deltas = []
    for name, (w, d, c, (pcs_m, side_m, pb_m, cd_m, ch_m)) in MEASURED.items():
        s = {"layout": "hiding", "width": w, "degree": d, "log_height": 6, "constraints": c, "ops": {}}
        cfg = m.pcs_cfg(s, FRI, 8)
        pcs, pb = m.pcs_exec(cfg), m.stark_bytes(s, cfg)
        ch = fit_model.charged(pcs + side_m, TPB * cd_m)
        deltas.append((pcs_m / pcs - 1, pb_m / pb - 1, pcs_m - pcs, pb_m - pb))
        print(json.dumps({"opening": name, "matrices": sum(len(t) for t in cfg["trees"]),
                          "pcs_exec_model_over_measured": round(pcs / pcs_m, 3),
                          "proof_bytes_model_over_measured": round(pb / pb_m, 3),
                          "charged_model_over_measured": round(ch / ch_m, 3)}))
    rel_pcs = max(x[0] for x in deltas)
    rel_pb = max(x[1] for x in deltas)
    here = os.path.dirname(os.path.abspath(__file__))
    for line in open(os.path.join(here, "p2ref.jsonl")):
        r = json.loads(line)
        if r["pick"] != "cheapest_gas":
            continue
        pb = r["proof_bytes"] * (1 + rel_pb)
        ch = fit_model.charged(r["exec"] + rel_pcs * r["pcs_exec"],
                               TPB * (r["calldata_bytes"] + rel_pb * r["proof_bytes"]))
        print(json.dumps({"statement": r["name"], "bits": r["target"],
                          "model": [r["proof_bytes"], r["charged"]],
                          "with_small_trace_error": [round(pb), round(ch)]}))


if __name__ == "__main__":
    main()
