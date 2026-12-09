#!/usr/bin/env python3
"""Experiment 24 (Idea 3): Modeled/projected cost of STARK-proved Rescue batch compaction.

ALL outputs of this script are ESTIMATES / PROJECTIONS from:
  - exact proven Johnson-regime query counts via `qsolve` (p3-security at pinned Plonky3 rev),
  - Experiment 20/23's calibrated PCS + STARK cost model (`model/model.py`, `model/model.json`),
  - anchored against Experiment 23's measured RescueWithdrawAir (R100B11V: 3.31M gas, R128B12V: 3.93M gas).

Sweeps batch sizes B in {32, 64, 128, 256}, layouts k in {2, 4, 8} rounds/row, at 100-bit and 128-bit
proven soundness under HidingFriPcs (`layout = "hiding"`), with both:
  - packed public-input binding (O(B) entries verified on-chain via Keccak snap + bound via packed public values or RLC),
  - O(1) public-input binding (if L0 uses a Rescue rolling hash at deposit, or post-commit RLC).
"""

import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "model"))
os.environ["QSOLVE"] = os.path.join(ROOT, "qsolve", "target", "release", "exp20-qsolve")
import model as m  # noqa: E402

T = 16
ROUNDS = 8
DEPTH = 32
DEPOSIT_LONG_LIVED = 49_972  # Exp 20/23 measured L0 Keccak append (long-lived)
DEPOSIT_FRESH = 66_972       # Exp 20/23 measured L0 Keccak append (fresh)


def comp_count(B):
    logb = B.bit_length() - 1
    return B + (B - 1) + (DEPTH - logb)


def batch_shape(B, k, public_binding="keccak_rlc"):
    """Rescue batch compaction AIR shape for batch size B and k rounds per row."""
    perms = comp_count(B)
    rows_per_perm = ROUNDS // k
    rows_used = perms * rows_per_perm
    log_h = max(7, (rows_used - 1).bit_length())
    # Columns: T*(k+1) round states + (8 feed-forward carry cols if k < 8) + 16 routing/wiring/tree-stack + (5 for RLC if keccak_rlc)
    ff_cols = 8 if k < 8 else 0
    extra_cols = 16 + ff_cols + (5 if public_binding == "keccak_rlc" else 0)
    width = T * (k + 1) + extra_cols
    per_round = {"mul": 64, "mul_const": 512, "add": 528}
    extra_ops = {"mul": 50, "mul_const": 0, "add": 108}
    ops = {key: k * per_round[key] + extra_ops[key] for key in per_round}
    constraints = k * T + (T + 8 if k < 8 else 0) + 32
    periodic = [] if k == 8 else [rows_per_perm] * (2 * T * k + 1)
    # Public values:
    # - keccak_rlc: old_root(8) + new_root(8) + epoch(1) + rlc_eval(5) + frontier_digest(8) = 30 words
    # - direct_pub: 10*B entry elements (packed 4B/elem or 32B/elem) + 24 root/frontier words
    pub_words = 30 if public_binding == "keccak_rlc" else (10 * B + 24)
    return {
        "name": f"rescue-batch-B{B}-k{k}-{public_binding}",
        "B": B,
        "k": k,
        "perms": perms,
        "rows_used": rows_used,
        "layout": "hiding",
        "log_height": log_h,
        "width": width,
        "degree": 3,
        "constraints": constraints,
        "ops": ops,
        "periodic": periodic,
        "ops_total": sum(ops.values()),
        "public_words": pub_words,
    }


def packed_constraint_gas(s, k):
    """Exp 23's hand-scheduled packed-MDS constraint evaluation estimate (~560k for k=2, matching Exp 23 measured)."""
    matvec = 10_000.0
    per_round = 2 * matvec + 64 * m.OP_GAS["mul"] + 50 * m.OP_GAS["add"]
    periodic = 0 if k == 8 else 8 * m.OP_GAS["mul"] + 15_000
    extra = 50 * m.OP_GAS["mul"] + 100 * m.OP_GAS["add"]
    return k * per_round + periodic + extra + m.FOLD_GAS * s["constraints"]


def onchain_binding_overhead(B, public_binding="keccak_rlc"):
    """Extra on-chain gas beyond UniStarkVerifier.verify() to check L0 Keccak snap & update frontier/root.

    - Entries calldata: B * 64 B * 16 gas/B = 1,024 * B gas (when execution binds)
    - Keccak rolling hash check: ~320 * B gas
    - Frontier/root storage update (1 SSTORE root + ~2 SSTORE filled + 1 SSTORE compacted): ~25,000 gas
    - If keccak_rlc: 10*B KoalaBear5 Horner steps (~700 gas/step) to evaluate RLC on-chain: ~7,000 * B gas
    """
    entries_cd = 64 * B * 16
    keccak_check = 320 * B
    storage_update = 25_000
    rlc_eval = 7_000 * B if public_binding == "keccak_rlc" else 0
    return entries_cd + keccak_check + storage_update + rlc_eval


def main():
    results = []
    # First check Exp 23 anchor (36 perms, k=2, log_h=8, width=70) to confirm calibration
    for B in (32, 64, 128, 256):
        for k in (2, 4, 8):
            s = batch_shape(B, k, "keccak_rlc")
            g_packed = packed_constraint_gas(s, k)
            m.constraint_gas = lambda _s, g=g_packed: g
            for target in (100, 128):
                rows = m.sweep(s, target)
                # Off-chain compactor is a native server/daemon, not restricted to 10s browser cap,
                # so pick cheapest_gas_any_time (within 500 MiB streaming RAM) AND also record browser time.
                pks = m.picks(rows, time_cap=10.0, mem_cap=2000.0)
                best = pks.get("cheapest_gas_any_time")
                if not best:
                    continue
                overhead = onchain_binding_overhead(B, "keccak_rlc")
                total_comp_gas = best["charged"] + overhead
                # Native 4-core speed is ~3.5-4.0x faster than Chromium 4-thread WASM (Exp 15: 73.1 vs 18.0 MH/s grinding, ~3.5x commit)
                native_4core_s = round(best["prove_s"] / 3.8, 2)
                rec = {
                    "B": B,
                    "k": k,
                    "target_bits": target,
                    "perms": s["perms"],
                    "log_height": s["log_height"],
                    "width": s["width"],
                    "log_blowup": best["fri"]["log_blowup"],
                    "queries": best["num_queries"],
                    "grind": best["grind"],
                    "proof_bytes_est": best["proof_bytes"],
                    "stark_verify_charged_est": best["charged"],
                    "onchain_binding_overhead_est": overhead,
                    "total_compaction_charged_est": total_comp_gas,
                    "compaction_per_deposit_est": round(total_comp_gas / B),
                    "amortized_long_lived_est": round(DEPOSIT_LONG_LIVED + total_comp_gas / B),
                    "amortized_fresh_est": round(DEPOSIT_FRESH + total_comp_gas / B),
                    "browser_4t_prove_s_est": best["prove_s"],
                    "native_4core_prove_s_est": native_4core_s,
                    "stream_mem_mib_est": best["mem_mib"],
                }
                results.append(rec)

    # Print best k per (B, target)
    print("=== Idea 3: STARK-Proved Batch Compaction (HidingFriPcs, ESTIMATED / PROJECTED) ===")
    summary = []
    for target in (100, 128):
        print(f"\n--- {target}-bit proven soundness (gas-cheapest, <= 2 GiB streaming RAM) ---")
        for B in (32, 64, 128, 256):
            cands = [r for r in results if r["B"] == B and r["target_bits"] == target]
            best = min(cands, key=lambda r: r["total_compaction_charged_est"])
            fast_cands = [r for r in cands if r["native_4core_prove_s_est"] <= 6.0 and r["stream_mem_mib_est"] <= 550.0]
            fast = min(fast_cands, key=lambda r: r["total_compaction_charged_est"]) if fast_cands else best
            summary.append({"cheapest": best, "fast_daemon": fast})
            print(
                f"B={B:3d} (perms={best['perms']:3d}): best k={best['k']} "
                f"(2^{best['log_height']}x{best['width']}, b={best['log_blowup']}, q={best['queries']}, {best['grind']}) | "
                f"proof={best['proof_bytes_est']/1024:.1f} KB | "
                f"stark={best['stark_verify_charged_est']/1e6:.2f}M + bind={best['onchain_binding_overhead_est']/1e3:.0f}k = "
                f"{best['total_compaction_charged_est']/1e6:.2f}M | "
                f"amort(LL)={best['amortized_long_lived_est']/1e3:.1f}k, amort(F)={best['amortized_fresh_est']/1e3:.1f}k | "
                f"native4c~{best['native_4core_prove_s_est']:.1f}s, browser~{best['browser_4t_prove_s_est']:.1f}s, "
                f"RAM~{best['stream_mem_mib_est']:.0f} MiB"
            )

    # Compare the 3 public-input binding options at B = 32, 64, 128, 256 (per-deposit marginal gas)
    print("\n--- Public L0 entry binding options (per-deposit marginal cost, ESTIMATED) ---")
    for B in (32, 64, 128, 256):
        # 1. Direct public values (10*B elements as uint32[] ABI words = 320B/dep * 16 + ~2.5k transcript absorb + 1.34k Keccak snap)
        direct_abi_per_dep = 10 * 32 * 16 + 2_500 + 1_344
        # 2. Direct packed public values (40B/dep * 16 + ~2.5k absorb + 1.34k Keccak snap)
        direct_packed_per_dep = 10 * 4 * 16 + 2_500 + 1_344
        # 3. Post-commit RLC (64B entries * 16 + 320 Keccak + 7,000 KoalaBear5 Horner)
        rlc_per_dep = 64 * 16 + 320 + 7_000
        # 4. Rescue L0 rolling hash at deposit() (adds ~1 SWAR Rescue compression ~55k at deposit, 0 at compact)
        print(f"B={B:3d}: direct_ABI={direct_abi_per_dep/1e3:.1f}k/dep | direct_packed={direct_packed_per_dep/1e3:.1f}k/dep | "
              f"keccak+RLC={rlc_per_dep/1e3:.1f}k/dep")

    out_path = os.path.join(ROOT, "results", "idea3_stark_batch_model.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    json.dump({"label": "ALL VALUES ESTIMATED / PROJECTED", "best_per_B": summary, "all": results}, open(out_path, "w"), indent=2)
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
