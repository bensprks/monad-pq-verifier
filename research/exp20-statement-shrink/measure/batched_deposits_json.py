#!/usr/bin/env python3
"""Write batched_deposits.json from the raw results.

    python3 -I measure/batched_deposits_json.py measure/results batched_deposits.json
"""
import json, sys, math
R = sys.argv[1]            # research measure/results dir
out = sys.argv[2]
dep = json.load(open(f"{R}/depgas.json"))
bat = json.load(open(f"{R}/depgas_batch.json"))
def one(f):
    d = json.load(open(f)); return d[0] if isinstance(d, list) else d
c = dep["compress"]["per_compression"]
batched = {}
for B in (32, 64):
    lb = int(math.log2(B))
    comp = {"leaves": B, "subtree_nodes": B - 1, "upper_path": 32 - lb}
    n = sum(comp.values())
    ll, fr = bat[f"L0Pool{B}/long_lived"], bat[f"L0Pool{B}/fresh"]
    batched[str(B)] = {
        "deposit_append_charged_median": {"long_lived": ll["deposit_charged_median"], "fresh": fr["deposit_charged_median"]},
        "compaction_charged": {"long_lived": [x["charged"] for x in ll["compactions"]], "fresh": [x["charged"] for x in fr["compactions"]]},
        "compaction_calldata_bytes": ll["compactions"][0]["calldata_bytes"],
        "compressions_per_compaction": dict(comp, total=n),
        "compaction_overhead_beyond_compressions_estimated": round(ll["compaction_charged_mean"] - n * c),
        "per_deposit_with_compaction_share": {"long_lived": round(ll["deposit_plus_compaction_share"]), "fresh": round(fr["deposit_plus_compaction_share"])},
        "compaction_share_per_deposit": {"long_lived": round(ll["compaction_per_deposit"]), "fresh": round(fr["compaction_per_deposit"])},
        "snapshot_check_charged": {k: v["charged"] for k, v in ll["snapshot_check"].items()},
        "runtime_bytes": ll["runtime_bytes"],
    }
l0 = {}
base = {"P2L0P100B12": "bench_inl_P2P100B12.json", "P2L0P128B12": "bench_inl_P2P128B12.json", "P2L0P128B13Q26": "bench_pow_P2P128B13Q26.json"}
for name, bf in base.items():
    r, b = one(f"{R}/bench_l0_{name}.json"), one(f"{R}/{bf}")
    cfg = r["config"]
    sp = lambda x: (x["split_first_proof"]["pcs_only_execution_gas"], x["split_first_proof"]["derived_stark_side_execution_gas"])
    l0[name] = {
        "bits": 100 if "P100" in name else 128, "log_blowup": cfg["log_blowup"], "queries": cfg["num_queries"],
        "pow_ood_batch_query_commit": [cfg["ood_pow_bits"], cfg["batch_pow_bits"], cfg["query_pow_bits"], cfg["commit_pow_bits"]],
        "proof_bytes": r["proof_bytes"], "calldata_bytes": r["calldata_bytes_max"], "charged_gas": r["charged_gas_max"],
        "without_l0_branch": {"proof_bytes": b["proof_bytes"], "calldata_bytes": b["calldata_bytes_max"], "charged_gas": b["charged_gas_max"]},
        "delta": {"proof_bytes": r["proof_bytes"] - b["proof_bytes"], "calldata_bytes": r["calldata_bytes_max"] - b["calldata_bytes_max"],
                  "charged_gas": r["charged_gas_max"] - b["charged_gas_max"],
                  "pcs_execution": sp(r)[0] - sp(b)[0], "stark_side_execution": sp(r)[1] - sp(b)[1]},
        "runtime_bytes": r["deployment"]["runtime_bytes"],
    }
doc = {
    "experiment": "exp20-statement-shrink, docs/RESEARCH.md §14.9",
    "labels": "all values measured on anvil --network monad (charged gas, gas_limit billing) unless a key ends in _estimated or sits under 'model'",
    "tree": {
        "hash": "Poseidon2-KoalaBear-16, 2-to-1 feed-forward compression (digest = (perm(left||right)[0..8] + left) mod P; ePrint 2023/323 §5.2 / USENIX Security 2026 PA mode), Plonky3 constants; leaves domain-tagged",
        "shape": "binary, depth 32, 8-element (248-bit) digests, append-only, 32-entry root history",
        "implementation": "reference Yul (measure/gen_p2sol.py)",
        "gas_per_compression": round(c),
        "single_insert_charged_median": {"long_lived": dep["inserts"]["P2Tree/long_lived"]["charged_median"], "fresh": dep["inserts"]["P2Tree/fresh"]["charged_median"]},
        "keccak256_4ary_depth16_insert_charged_median": {"long_lived": dep["inserts"]["Keccak4Tree/long_lived"]["charged_median"], "fresh": dep["inserts"]["Keccak4Tree/fresh"]["charged_median"]},
    },
    "l0": {
        "deposit": "entry = note (8 elements) + value + label, as two words; chain head c_i = keccak256(c_{i-1} || note || meta) stored per slot; entry emitted as an event",
        "epochs_kept": 8,
        "compaction": "permissionless: entries from calldata, chain recheck, B leaf hashes, B-1 subtree nodes, insert at level log2(B), 32 - log2(B) upper-path nodes",
    },
    "batched": batched,
    "model": {
        "compaction_gas_estimated": "overhead_B + B * leaf_hash_gas + (B - 1 + 32 - log2 B) * node_gas, overhead_B from batched[B].compaction_overhead_beyond_compressions_estimated",
        "per_deposit_gas_estimated": "deposit_append + compaction_gas / B",
        "note": "the append and the overhead are hash-independent (Keccak chain, storage, calldata); swap leaf_hash_gas and node_gas for another tree hash",
    },
    "l0_withdrawal_branch": {
        "air": "Poseidon2PathL0Air: path AIR + hidden flag + 32 one-hot selectors; 206 columns, 234 constraints (degree 3), 336 public values (32 entries x 10 + 16), 64 rows",
        "configs": l0,
    },
}
json.dump(doc, open(out, "w"), indent=2, ensure_ascii=False); open(out, "a").write("\n")
print(json.dumps({k: v["per_deposit_with_compaction_share"] for k, v in batched.items()}), {k: v["compaction_overhead_beyond_compressions_estimated"] for k, v in batched.items()})
print({k: v["delta"]["charged_gas"] for k, v in l0.items()})
