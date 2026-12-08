#!/usr/bin/env python3
"""PCS + calldata + STARK-overhead floor of a uni-STARK with W main columns and 2^logN rows, with a
negligible constraint polynomial (1 constraint, degree 4). Constraint evaluation gas adds to the
execution gas on top of these figures. Picks: cheapest charged gas with projected browser time
<= 10 s and memory <= 500 MiB. Output: JSON lines."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model as m  # noqa: E402

for layout in ("lean", "hiding"):
    for logN in (10, 11, 12, 13, 14, 15):
        for W in (100, 150, 200, 250, 300, 441):
            s = {"name": f"floor/{layout}/2^{logN}/W{W}", "layout": layout, "log_height": logN, "width": W,
                 "degree": 4, "constraints": 1, "ops": {}, "ops_total": 1000}
            for t in (100, 128):
                p = m.picks(m.sweep(s, t))
                for k in ("cheapest_gas", "cheapest_gas_any_time"):
                    if k in p:
                        print(json.dumps({"layout": layout, "log_height": logN, "width": W, "target": t,
                                          "pick": k, **p[k]}), flush=True)
