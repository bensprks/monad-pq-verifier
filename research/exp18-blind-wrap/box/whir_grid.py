import json, subprocess, sys
B = "/work/exp03/experiments/03-whir-baseline/prover/target/release/whir-open"
out = []
for prof in (100, 128):
    for k in range(14, 27):
        for lir in range(2, 13):
            if k + lir > 28:
                continue
            for pw in (20, 24, 28, 30):
                r = subprocess.run([B, "config", "--k", str(k), "--lir", str(lir), "--ff", "4", "--arity", "2",
                                    "--digest", "32", "--pow", str(pw), "--profile", str(prof)],
                                   capture_output=True, text=True)
                d = json.loads(r.stdout)
                s = d.get("schedule") or {}
                q = [x["num_queries"] for x in s.get("rounds", [])] + ([s["final"]["num_queries"]] if s else [])
                pows = [x["pow_bits"] for x in s.get("rounds", [])] + ([s["final"]["pow_bits"]] if s else [])
                out.append({"k": k, "lir": lir, "pow": pw, "profile": prof, "feasible": d["feasible"], "queries": q,
                            "round_pow_bits": pows, "error": str(d.get("error", ""))[:120]})
json.dump(out, open("/work/results/whir_feasibility.json", "w"), indent=0)
print(len(out), sum(o["feasible"] for o in out))
for prof in (100, 128):
    for k in range(14, 27):
        row = [f"l{o['lir']}:{sum(o['queries'])}" for o in out
               if o["profile"] == prof and o["k"] == k and o["feasible"] and o["pow"] == 30]
        print(prof, k, " ".join(row))
