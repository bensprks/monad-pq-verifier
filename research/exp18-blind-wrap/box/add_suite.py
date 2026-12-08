import json, sys
path = sys.argv[1]
p = json.load(open(path))
items = []
for b, q in [(1, 163), (2, 82), (3, 55), (4, 41)]:
    for prover in ["stream", "stock"]:
        name = f"exp18/rf20/b{b}/{prover}/pow"
        items.append({"kind": "prove", "label": name, "job": {
            "name": name, "layout": "hiding",
            "shape": {"log_height": 13, "width": 441, "preprocessed_width": 0, "degree": 4, "constraints": 770},
            "fri": {"log_blowup": b, "num_queries": q, "pow_bits": 20, "side_pow_bits": 20, "commit_pow_bits": 16,
                    "max_log_arity": 3, "log_final_poly_len": 2, "cap_height": 0},
            "aux": 0, "prover": prover, "seed": 0, "verify": False}})
p["suites"]["exp18"] = {"label": "Experiment 18 Layer-1 proxy",
    "note": "Register-file Keccak AIR shape (20 perms) under HidingFriPcs, g20 grinding.",
    "items": items}
json.dump(p, open(path, "w"), indent=1)
print(len(items))
