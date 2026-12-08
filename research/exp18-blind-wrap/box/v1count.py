"""Count the Keccak-f permutations Plonky3's verifier runs on real register-file HidingFriPcs proofs."""
import json, subprocess
E = "/work/exp13/research/exp13-keccak-air/prover/target/release/exp13"
RES = "/work/exp13/research/exp13-keccak-air/results"
shape = next(json.loads(l)["shape"] for l in open(f"{RES}/shapes.jsonl") if json.loads(l)["design"] == "register-file")
PRESETS = {"g20": {"query_pow_bits": 20, "side_pow_bits": 20, "commit_pow_bits": 16},
           "g26": {"query_pow_bits": 26, "side_pow_bits": 24, "commit_pow_bits": 20}}
reqs = []
for target in (101.0, 129.0):
    for preset, pw in PRESETS.items():
        for b in (1, 2, 3, 4, 6):
            fri = {"log_blowup": b, "num_queries": 0, "max_log_arity": 3, "log_final_poly_len": 2, **pw}
            reqs.append({"shape": shape, "layout": "hiding", "fri": fri, "target": target, "preset": preset})
out = subprocess.run([E, "queries"], input="\n".join(json.dumps(r) for r in reqs), capture_output=True, text=True,
                     check=True).stdout.splitlines()
rows = []
for r, line in zip(reqs, out):
    q = json.loads(line)["num_queries"]
    f = r["fri"]
    if not q:
        continue
    p = subprocess.run([E, "prove", "--design", "register-file", "--perms", "20", "--log-blowup", str(f["log_blowup"]),
                        "--queries", str(q), "--query-pow", str(f["query_pow_bits"]), "--side-pow",
                        str(f["side_pow_bits"]), "--commit-pow", str(f["commit_pow_bits"]), "--max-log-arity", "3",
                        "--log-final-poly", "2"], capture_output=True, text=True, check=True)
    cnt = json.loads(next(l for l in p.stderr.splitlines() if l.startswith("V1COUNT ")).split(" ", 1)[1])
    rec = json.loads(p.stdout.splitlines()[-1])
    row = {"target_bits": r["target"], "preset": r["preset"], "log_blowup": f["log_blowup"], "queries": q,
           **{k: v for k, v in cnt.items() if k != "fri"},
           "perms_total": cnt["leaf_perms"] + cnt["compress_perms"] + cnt["challenger_perms"],
           "verified_record": rec.get("verified")}
    rows.append(row)
    print(json.dumps(row), flush=True)
json.dump(rows, open("/work/results/v1count.json", "w"), indent=1)
