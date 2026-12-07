#!/usr/bin/env python3
"""Time every approach in experiment 04, one measurement at a time.

Each PLAN entry is one approach and variant. For each N it is timed natively
(16 threads and 1 thread) and as single-threaded WASM under Node, and at N = 20
also in headless Chromium. Every unit is five runs after one warm-up, each in a
fresh process or browser. Nothing is compiled here: build first with
`./run.sh --build-only`. Each unit's report goes to
results/raw/<id>-n<N>-<env>.json (not committed), with the machine, the
toolchain versions and the 1-minute load average at the start and end of the
unit. summarize.py condenses them into results/summary.json. Take timings on an
otherwise idle machine.

  python3 -I bench.py                       # the whole plan (about 40 minutes on an M3 Max)
  python3 -I bench.py --only plonky3        # entries whose id starts with this
  python3 -I bench.py --list                # show the plan
  python3 -I bench.py --reps 1 --warmup 0 --out-dir /tmp/smoke   # quick check that every unit runs
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
P = os.path.join(HERE, "provers")
OUT = os.path.join(HERE, "results", "raw")
NS = (16, 20, 64)
ALL_ENVS = ("native-16t", "native-1t", "wasm-node-1t", "wasm-chromium-1t")


def entry(id_, native, wasm=None, ns=NS, profile=128, envs=ALL_ENVS, chromium_ns=(20,), reps=5,
          wasm_ns=None, wasm_reps=None, wasm_warmup=1):
    """One approach and variant. WASM runs every N in `ns` unless `wasm_ns` narrows it;
    slow WASM builds (past the stop rule) take fewer runs (`wasm_reps`, `wasm_warmup`)."""
    return {"id": id_, "native": native, "wasm": wasm, "ns": ns, "profile": profile,
            "envs": envs, "chromium_ns": chromium_ns, "reps": reps,
            "wasm_ns": wasm_ns or ns, "wasm_reps": wasm_reps or reps, "wasm_warmup": wasm_warmup}


def plonky3(backend, log_blowup, profile=128, ext=0):
    bin_ = os.path.join(P, "plonky3", "target", "release", "prove")
    native = [bin_, "--backend", backend, "--log-blowup", str(log_blowup), "--profile", str(profile)]
    if ext:
        native += ["--ext", str(ext)]
    wasm = None
    if ext in (0, 8 if profile > 100 else 4):
        wasm = {"pkg": os.path.join(P, "plonky3", "pkg"), "name": "exp04_plonky3",
                "fn": f"run_{backend}", "extra": [log_blowup]}
    return native, wasm


def flock(variant, log_inv_rate, profile=128):
    bin_ = os.path.join(P, "flock", "target", "release", "prove")
    native = [bin_, "--variant", variant, "--log-inv-rate", str(log_inv_rate), "--profile", str(profile)]
    wasm = {"pkg": os.path.join(P, "flock", "pkg"), "name": "keccak_xn_flock", "fn": "run_with",
            "extra": [1 if variant == "batch" else 0, log_inv_rate]}
    return native, wasm


def spartan_whir(profile, zk=False):
    bin_ = os.path.join(P, "spartan-whir", "target", "release", "prove")
    native = [bin_, "prove", "--profile", str(profile)] + (["--zk"] if zk else [])
    wasm = {"pkg": os.path.join(P, "spartan-whir", "pkg"), "name": "exp04_spartan_whir", "fn": "run_with",
            "extra": [5, zk]}
    return native, wasm


def provekit():
    bin_ = os.path.join(P, "provekit", "target", "release", "provekit-keccak-xn")
    wasm = {"pkg": os.path.join(P, "provekit", "pkg"), "name": "provekit_keccak_xn", "fn": "run", "extra": []}
    return [bin_, "prove"], wasm


def keccacheck(profile=128):
    bin_ = os.path.join(P, "keccacheck", "target", "release", "keccacheck-prover")
    native = [bin_, "prove", "--profile", str(profile)]
    wasm = {"pkg": os.path.join(P, "keccacheck", "pkg"), "name": "keccacheck_prover", "fn": "run", "extra": []}
    return native, wasm


PLAN = [
    # Plonky3 keccak-air, uni-stark, hiding FRI (ZK).
    entry("plonky3-uni-r2", *plonky3("uni", 1)),
    entry("plonky3-uni-r4", *plonky3("uni", 2)),
    entry("plonky3-uni-r2-p100", *plonky3("uni", 1, 100), ns=(20,), profile=100),
    entry("plonky3-uni-r4-p100", *plonky3("uni", 2, 100), ns=(20,), profile=100),
    # Plonky3 keccak-air, multi-stark, WHIR (not ZK).
    entry("plonky3-multi-r2", *plonky3("multi", 1)),
    entry("plonky3-multi-r4", *plonky3("multi", 2)),
    entry("plonky3-multi-r2-p100-d8", *plonky3("multi", 1, 100, 8), ns=(20,), profile=100,
          envs=("native-16t", "native-1t")),
    entry("plonky3-multi-r2-p100-d4", *plonky3("multi", 1, 100, 4), ns=(20,), profile=100),
    # Flock (not ZK): the whole chain in one instance (C1-C5), and the batch layout (C1 only).
    entry("flock-chain-r2", *flock("chain", 1)),
    entry("flock-chain-r8", *flock("chain", 3)),
    entry("flock-batch-r2", *flock("batch", 1), ns=(16, 20, 64, 128), chromium_ns=(20, 128)),
    entry("flock-batch-r8", *flock("batch", 3), ns=(16, 20, 64, 128), chromium_ns=(20, 128)),
    entry("flock-chain-r2-p100", *flock("chain", 1, 100), ns=(20,), profile=100),
    # keccacheck: GKR over BN254 Fr, WHIR commitment to the input bits (not ZK, C1 and C5 only).
    entry("keccacheck", *keccacheck()),
    entry("keccacheck-p100", *keccacheck(100), ns=(20,), profile=100),
    # spartan-whir: our bit-level R1CS, Spartan + WHIR over KoalaBear (quintic), Poseidon2 Merkle and
    # Fiat-Shamir (its Keccak engine has no PCS). Not ZK by default; `--zk` is upstream's full-ZK path.
    # Profile 128 is out of reach (119 bits at most); the "-p128" entry records that best effort.
    # Its WASM memory grows about linearly (1.5 GB at N = 20), so N = 64 would pass wasm32's 4 GiB.
    entry("spartan-whir-p100", *spartan_whir(100), profile=100, wasm_ns=(16, 20)),
    entry("spartan-whir-p128", *spartan_whir(128), ns=(20,), profile=128),
    entry("spartan-whir-zk-p100", *spartan_whir(100, zk=True), ns=(20,), profile=100),
    # ProveKit: Noir -> R1CS -> Spartan + WHIR over BN254 Fr, Keccak-256 Merkle, hiding witness
    # commitment (partial ZK). The WASM build embeds only the N = 20 key. A WASM proof takes tens
    # of seconds, well past the stop rule, so it gets two runs and no warm-up.
    entry("provekit", *provekit(), wasm_ns=(20,), wasm_reps=2, wasm_warmup=0),
    entry("provekit-p100", provekit()[0] + ["--profile", "100"], None, ns=(20,), profile=100,
          envs=("native-16t", "native-1t")),
]


def run(cmd):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=HERE)


def load_avg():
    return round(os.getloadavg()[0], 2)


def version(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


# The toolchain run.sh builds with. The harness's provenance records the default rustc instead.
BUILD = {"rustc": version(["rustc", "+1.96.0", "--version"]),
         "wasm_bindgen": version(["wasm-bindgen", "--version"])}


def measure(e, n, env, out_dir, reps, warmup):
    """Time one (entry, N, environment) unit and annotate its report with the load average and toolchain."""
    out = os.path.join(out_dir, f"{e['id']}-n{n}-{env}.json")
    native = env.startswith("native")
    reps = reps if reps is not None else (e["reps"] if native else e["wasm_reps"])
    warmup = warmup if warmup is not None else (1 if native else e["wasm_warmup"])
    load_start = load_avg()
    if native:
        threads = int(env.split("-")[1].rstrip("t"))
        cmd = e["native"] + ["--n", str(n)]
        run([sys.executable, "-I", os.path.join(HERE, "measure_native.py"), "--env", env,
             "--threads", str(threads), "--reps", str(reps), "--warmup", str(warmup), "--out", out, "--"] + cmd)
    else:
        w = e["wasm"]
        run([sys.executable, "-I", os.path.join(HERE, "wasm", "measure_wasm.py"), "--pkg", w["pkg"],
             "--name", w["name"], "--fn", w["fn"], "--extra", json.dumps(w["extra"]), "--n", str(n),
             "--profile", str(e["profile"]), "--env", env, "--reps", str(reps),
             "--warmup", str(warmup), "--out", out])
    with open(out) as f:
        data = json.load(f)
    data["prover"]["load_avg_1min"] = {"start": load_start, "end": load_avg()}
    data["prover"]["build"] = BUILD
    with open(out, "w") as f:
        f.write(json.dumps(data, indent=2) + "\n")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--only", default="", help="run entries whose id starts with this")
    p.add_argument("--env", default="", help="run only this environment")
    p.add_argument("--n", type=int, default=0, help="run only this N")
    p.add_argument("--skip-existing", action="store_true")
    p.add_argument("--list", action="store_true")
    p.add_argument("--reps", type=int, help="override every unit's repetitions")
    p.add_argument("--warmup", type=int, help="override every unit's warm-up runs")
    p.add_argument("--out-dir", default=OUT, help="where unit reports go (default results/raw)")
    args = p.parse_args(argv)
    for e in PLAN:
        if not e["id"].startswith(args.only):
            continue
        for n in e["ns"]:
            if args.n and n != args.n:
                continue
            for env in e["envs"]:
                if args.env and env != args.env:
                    continue
                if env.startswith("wasm") and (not e["wasm"] or n not in e["wasm_ns"]):
                    continue
                if env == "wasm-chromium-1t" and n not in e["chromium_ns"]:
                    continue
                if args.list:
                    print(e["id"], n, env)
                    continue
                out = os.path.join(args.out_dir, f"{e['id']}-n{n}-{env}.json")
                if args.skip_existing and os.path.exists(out):
                    continue
                measure(e, n, env, args.out_dir, args.reps, args.warmup)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
