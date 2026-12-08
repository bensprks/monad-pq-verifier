#!/usr/bin/env python3
"""Experiment 13 sweep driver. Runs on the benchmark host inside the pinned Rust container,
with the workspace mounted at /work:

    /work/src            this directory (exp13 prover crate under prover/)
    /work/repo           the repository at `main` (HidingFriVerifier, exporter, monad_bench.py)
    /work/foundry        forge / cast / anvil (anvil must support `--network monad`)
    /work/target         shared cargo target dir (exp13 and monad-pq-prover binaries)
    /work/results        outputs (JSON lines)

Steps (each resumable; finished entries are skipped):

    sweep.py shapes     one real proof per design at a small FRI setting: the committed shape
    sweep.py queries    fewest queries per (design, profile, grinding, blowup, arity, final poly)
    sweep.py sizes      a real proof per distinct FRI setting, without grinding: same layout and
                        byte count as the ground proof (a PoW witness is 4 bytes either way)
    sweep.py gas        the repository exporter at the same PCS shape and FRI setting (with real
                        grinding), verified by HidingFriVerifier on `anvil --network monad`
    sweep.py gas-uncapped  the settings over Monad's 30M per-transaction gas cap, measured without it
    sweep.py picks      gas-cheapest and smallest proof per (design, profile, grinding)
    sweep.py verify     each pick with real grinding, and its gas over 5 openings with mutations
    sweep.py decompose  gas of the LogUp tree vs the register file's extra columns
    sweep.py lean       LeanZK reference at the g26 gas-cheapest picks (experiment 12's prover)
"""

import argparse
import itertools
import json
import os
import subprocess
import sys
import tempfile

W = os.environ.get("WORK", "/work")
EXP13 = f"{W}/target/release/exp13"
EXPORTER = f"{W}/target/release/monad-pq-prover"
REPO = f"{W}/repo"
RES = f"{W}/results"
PERMS = 20
DESIGNS = ("logup-bus", "register-file", "wide")
PROFILES = {"100": 100.0, "128": 128.0}
# Grinding presets: g26 is experiment 12's (query 26, batch/OOD/lookup 24, fold 20 bits).
PRESETS = {
    "g26": {"query_pow_bits": 26, "side_pow_bits": 24, "commit_pow_bits": 20},
    "g20": {"query_pow_bits": 20, "side_pow_bits": 20, "commit_pow_bits": 16},
}
BLOWUPS = range(3, 8)
ARITIES = (1, 2, 3)
FINALS = (1, 2, 3)


def jl_read(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def jl_append(path, obj):
    with open(path, "a") as f:
        f.write(json.dumps(obj) + "\n")


def run(cmd, **kw):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} failed ({r.returncode}): {r.stderr[-3000:]}")
    return r.stdout


def fri_args(fri):
    return ["--log-blowup", fri["log_blowup"], "--queries", fri["num_queries"], "--max-log-arity", fri["max_log_arity"],
            "--log-final-poly", fri["log_final_poly_len"], "--query-pow", fri["query_pow_bits"],
            "--commit-pow", fri["commit_pow_bits"], "--side-pow", fri["side_pow_bits"]]


def size_key(design, fri):
    return f"{design}/b{fri['log_blowup']}/a{fri['max_log_arity']}/f{fri['log_final_poly_len']}/q{fri['num_queries']}"


def gas_key(design, fri):
    return size_key(design, fri) + f"/p{fri['query_pow_bits']}.{fri['side_pow_bits']}.{fri['commit_pow_bits']}"


def cmd_shapes(_):
    out = f"{RES}/shapes.jsonl"
    done = {r["design"] for r in jl_read(out)}
    for d in DESIGNS:
        if d in done:
            continue
        fri = {"log_blowup": 3, "num_queries": 8, "max_log_arity": 3, "log_final_poly_len": 2,
               "query_pow_bits": 0, "side_pow_bits": 0, "commit_pow_bits": 0}
        rec = json.loads(run([EXP13, "prove", "--design", d, "--perms", PERMS, *fri_args(fri)]).splitlines()[-1])
        assert rec["verified"], rec
        jl_append(out, rec)
        print(d, rec["shape"])


def shapes():
    return {r["design"]: r["shape"] for r in jl_read(f"{RES}/shapes.jsonl")}


def cmd_queries(_):
    reqs = []
    for d, shape in shapes().items():
        for (prof, target), (preset, pow_), b, a, f in itertools.product(
                PROFILES.items(), PRESETS.items(), BLOWUPS, ARITIES, FINALS):
            fri = {"log_blowup": b, "num_queries": 0, "max_log_arity": a, "log_final_poly_len": f, **pow_}
            reqs.append({"shape": shape, "layout": "hiding", "fri": fri, "target": target,
                         "design": d, "profile": prof, "preset": preset})
    text = "\n".join(json.dumps(r) for r in reqs)
    lines = run([EXP13, "queries"], input=text).splitlines()
    with open(f"{RES}/queries.jsonl", "w") as fh:
        for r, line in zip(reqs, lines):
            ans = json.loads(line)
            fri = dict(r["fri"], num_queries=ans["num_queries"])
            fh.write(json.dumps({"design": r["design"], "profile": r["profile"], "preset": r["preset"],
                                 "fri": fri, "security": ans["security"]}) + "\n")
    print(len(reqs), "query requests solved")


def grid():
    return [q for q in jl_read(f"{RES}/queries.jsonl") if q["fri"]["num_queries"]]


def cmd_sizes(args):
    out = f"{RES}/sizes.jsonl"
    done = {r["key"] for r in jl_read(out)}
    todo = {}
    for q in grid():
        if args.design and q["design"] != args.design:
            continue
        k = size_key(q["design"], q["fri"])
        if k not in done:
            todo[k] = q
    print(len(todo), "proofs to run")
    for i, (k, q) in enumerate(sorted(todo.items())):
        fri = dict(q["fri"], query_pow_bits=0, side_pow_bits=0, commit_pow_bits=0)
        try:
            rec = json.loads(run([EXP13, "prove", "--design", q["design"], "--perms", PERMS, *fri_args(fri)]).splitlines()[-1])
            rec["key"] = k
            assert rec["verified"], k
        except Exception as e:  # noqa: BLE001 - record and continue the sweep
            rec = {"key": k, "error": str(e)[-500:]}
        jl_append(out, rec)
        print(i, k, rec.get("postcard_bytes"), rec.get("prove_ms"), flush=True)


def deploy_inputs():
    sys.path.insert(0, f"{REPO}/scripts")
    import bench_fixtures as bf  # noqa: E402
    art = json.load(open(f"{REPO}/out/HidingFriVerifier.sol/HidingFriVerifier.json"))
    bytecode = bytes.fromhex(art["bytecode"]["object"][2:])
    sel = bytes.fromhex(run(["cast", "sig", "verifyOpening(bytes32,bytes32[],bytes,bytes)"]).strip()[2:])
    return bf, art, bytecode, sel


def exporter_fixture(shape_rec, fri, seed, out_dir):
    batches = shape_rec["exporter_batches"]
    run([EXPORTER, "--log-height", shape_rec["shape"]["log_height"],
         "--widths", ",".join(str(w) for w, _ in batches), "--points", ",".join(str(p) for _, p in batches),
         "--log-blowup", fri["log_blowup"], "--max-log-arity", fri["max_log_arity"],
         "--log-final-poly", fri["log_final_poly_len"], "--queries", fri["num_queries"],
         "--batch-pow", fri["side_pow_bits"], "--commit-pow", fri["commit_pow_bits"],
         "--query-pow", fri["query_pow_bits"], "--seed", seed, "--out-dir", out_dir])
    return json.load(open(f"{out_dir}/fixture.json"))


def measure_gas(shape_rec, fri, seeds=(7,), mutations=0, noncanonical=None):
    import monad_bench as mb  # noqa: E402 (path set by deploy_inputs)
    bf, art, bytecode, sel = DEPLOY
    calldatas, cfg, fx0 = [], None, None
    with tempfile.TemporaryDirectory() as tmp:
        for s in seeds:
            d = f"{tmp}/{s}"
            fx = exporter_fixture(shape_rec, fri, s, d)
            cfg = cfg or fx["config"]
            fx0 = fx0 or fx
            calldatas.append(bf.encode_verify_opening(sel, fx))
    initcode = bytecode + bf.encode_constructor(art, cfg)
    rep = mb.measure(initcode, calldatas, mutations=mutations, noncanonical_limit=noncanonical)
    rep["exporter_proof_bytes"] = fx0["proof_bytes"]
    rep["exporter_claims_bytes"] = fx0["claims_bytes"]
    rep["config"] = cfg
    return rep


def cmd_gas(args):
    global DEPLOY
    DEPLOY = deploy_inputs()
    shape_recs = {r["design"]: r for r in jl_read(f"{RES}/shapes.jsonl")}
    sizes = {r["key"]: r for r in jl_read(f"{RES}/sizes.jsonl") if "error" not in r}
    out = f"{RES}/gas.jsonl"
    done = {r["key"] for r in jl_read(out)}
    todo = {}
    for q in grid():
        if args.design and q["design"] != args.design:
            continue
        if size_key(q["design"], q["fri"]) not in sizes:
            continue
        k = gas_key(q["design"], q["fri"])
        if k not in done:
            todo[k] = q
    print(len(todo), "gas runs")
    # Several workers may share the list: each claims a key by creating its claim file.
    claims = f"{RES}/gas.claims"
    os.makedirs(claims, exist_ok=True)
    for i, (k, q) in enumerate(sorted(todo.items())):
        try:
            os.close(os.open(f"{claims}/{k.replace('/', '_')}", os.O_CREAT | os.O_EXCL))
        except FileExistsError:
            continue
        try:
            rep = measure_gas(shape_recs[q["design"]], q["fri"])
            rec = {"key": k, "design": q["design"], "fri": q["fri"], **rep}
        except Exception as e:  # noqa: BLE001
            rec = {"key": k, "error": str(e)[-800:]}
        jl_append(out, rec)
        print(i, k, rec.get("bytes_max"), rec.get("charged_gas_max"), flush=True)


MONAD_TX_GAS_CAP = 30_000_000
WASM32_MEMORY_CAP = (4 << 30) / 1.045


def uncapped_gas(initcode, calldata):
    """Gas of one verification on an anvil (`--network monad`) without the per-transaction cap."""
    import time
    import monad_bench as mb  # noqa: E402
    port = mb._free_port()
    proc = subprocess.Popen(["anvil", "--silent", "--port", str(port), "--network", "monad",
                             "--gas-limit", "2000000000"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(200):
            try:
                node = mb.Node(f"http://127.0.0.1:{port}")
                break
            except Exception:  # noqa: BLE001 - anvil still starting
                time.sleep(0.1)
        addr = node.deploy(initcode)["contract_address"]
        return node.transact(addr, calldata)
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def cmd_gas_uncapped(_):
    """Settings whose valid opening was rejected under Monad's 30M per-transaction gas cap,
    measured again on an anvil (`--network monad`) without the cap, so their cost can be
    reported; they remain unusable on Monad."""
    bf, art, bytecode, sel = deploy_inputs()
    shape_recs = {r["design"]: r for r in jl_read(f"{RES}/shapes.jsonl")}
    capped = [r for r in jl_read(f"{RES}/gas.jsonl") if "error" in r]
    fri_of = {gas_key(q["design"], q["fri"]): q for q in grid()}
    out = f"{RES}/gas_uncapped.jsonl"
    claims = f"{RES}/gas_uncapped.claims"
    os.makedirs(claims, exist_ok=True)
    print(len(capped), "settings rejected under the cap")
    for i, r in enumerate(sorted(capped, key=lambda r: r["key"])):
        k = r["key"]
        try:
            os.close(os.open(f"{claims}/{k.replace('/', '_')}", os.O_CREAT | os.O_EXCL))
        except FileExistsError:
            continue
        q = fri_of[k]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                fx = exporter_fixture(shape_recs[q["design"]], q["fri"], 7, tmp)
            data = bf.encode_verify_opening(sel, fx)
            tx = uncapped_gas(bytecode + bf.encode_constructor(art, fx["config"]), data)
            rec = {"key": k, "design": q["design"], "fri": q["fri"], "bytes_max": len(data),
                   "gas_used_max": tx["gas_used"], "charged_gas_max": tx["charged_gas"],
                   "execution_gas_max": None, "exceeds_tx_gas_cap": tx["charged_gas"] > MONAD_TX_GAS_CAP,
                   "uncapped": True}
        except Exception as e:  # noqa: BLE001
            rec = {"key": k, "error": str(e)[-800:]}
        jl_append(out, rec)
        print(i, k, rec.get("bytes_max"), rec.get("charged_gas_max"), flush=True)


def cmd_picks(_):
    sizes = {r["key"]: r for r in jl_read(f"{RES}/sizes.jsonl") if "error" not in r}
    gas = {r["key"]: r for r in jl_read(f"{RES}/gas_uncapped.jsonl") if "error" not in r}
    gas.update({r["key"]: r for r in jl_read(f"{RES}/gas.jsonl") if "error" not in r})
    rows = []
    for q in grid():
        sk, gk = size_key(q["design"], q["fri"]), gas_key(q["design"], q["fri"])
        if sk not in sizes or gk not in gas:
            continue
        s, g = sizes[sk], gas[gk]
        rows.append({
            "design": q["design"], "profile": q["profile"], "preset": q["preset"], "fri": q["fri"],
            "proven_bits": q["security"]["proven_bits"], "binding_term": q["security"]["binding_term"],
            "logup_bits": q["security"]["logup_bits"],
            "stark_proof_bytes": s["postcard_bytes"], "stark_flat_bytes": s["flat_bytes"],
            "calldata_bytes": g["bytes_max"], "pcs_charged_gas": g["charged_gas_max"],
            "pcs_gas_used": g["gas_used_max"], "pcs_execution_gas": g["execution_gas_max"],
            "prove_ms_8core_nogrind": s["prove_ms"] + s["trace_ms"], "peak_rss_bytes": s["peak_rss_bytes"],
            "over_tx_gas_cap": g["charged_gas_max"] > MONAD_TX_GAS_CAP,
        })
    with open(f"{RES}/grid.jsonl", "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    picks = {}
    groups = {}
    for r in rows:
        groups.setdefault(f"{r['design']}/{r['profile']}/{r['preset']}", []).append(r)
    for k, rs in groups.items():
        # Settings within Monad's per-transaction gas cap when there are any (none for `wide`).
        fits = [r for r in rs if not r["over_tx_gas_cap"]] or rs
        picks[k] = {
            "cheapest_gas": min(fits, key=lambda r: r["pcs_charged_gas"]),
            # Fixed-width size (4-byte field elements, 32-byte digests): postcard's varints add ~1% noise.
            "smallest_proof": min(fits, key=lambda r: r["stark_flat_bytes"]),
        }
        # Provable as wasm32: native peak memory (which matched wasm32 linear memory within 1% in
        # experiment 12) under 4 GiB less experiment 12's 4.5% margin; and the cheapest at each rate.
        small = [r for r in fits if r["peak_rss_bytes"] <= WASM32_MEMORY_CAP]
        if small:
            picks[k]["cheapest_gas_wasm32"] = min(small, key=lambda r: r["pcs_charged_gas"])
        for b in BLOWUPS:
            at = [r for r in small if r["fri"]["log_blowup"] == b]
            if at:
                picks[k][f"cheapest_gas_b{b}"] = min(at, key=lambda r: r["pcs_charged_gas"])
    json.dump(picks, open(f"{RES}/picks.json", "w"), indent=1)
    for k, p in sorted(picks.items()):
        c, s = p.get("cheapest_gas_wasm32", p["cheapest_gas"]), p["smallest_proof"]
        print(f"{k:28s} gas-cheapest {c['pcs_charged_gas']:>10,} gas {c['stark_flat_bytes']:>8,} B {c['fri']}  |"
              f" smallest {s['stark_flat_bytes']:>8,} B {s['pcs_charged_gas']:>10,} gas")


def cmd_verify(_):
    """Each pick again: a real STARK proof with real grinding (its size must match the
    size-sweep proof), and the PCS gas over five independent openings with 32 random calldata
    mutations, all of which must be rejected."""
    global DEPLOY
    DEPLOY = deploy_inputs()
    picks = json.load(open(f"{RES}/picks.json"))
    shape_recs = {r["design"]: r for r in jl_read(f"{RES}/shapes.jsonl")}
    out = f"{RES}/verify.jsonl"
    done = {r["key"] for r in jl_read(out)}
    for k, p in sorted(picks.items()):
        design = k.split("/")[0]
        for which in ("cheapest_gas", "smallest_proof", "cheapest_gas_wasm32"):
            if which not in p:
                continue
            fri = p[which]["fri"]
            key = gas_key(design, fri)
            if key in done:
                continue
            done.add(key)
            try:
                os.makedirs(f"{RES}/verify.claims", exist_ok=True)
                os.close(os.open(f"{RES}/verify.claims/{key.replace('/', '_')}", os.O_CREAT | os.O_EXCL))
            except FileExistsError:
                continue
            proof = json.loads(run([EXP13, "prove", "--design", design, "--perms", PERMS, *fri_args(fri)]).splitlines()[-1])
            try:
                rep = measure_gas(shape_recs[design], fri, seeds=(1, 2, 3, 4, 5), mutations=32)
            except RuntimeError as e:  # over the per-transaction gas cap (`wide`)
                rep = {"error": str(e)[-300:], "charged_gas_max": None, "gas_spread": None, "mutations": None}
            rec = {"key": key, "picked_as": f"{k}/{which}", "design": design, "fri": fri,
                   "stark_verified": proof["verified"], "stark_proof_bytes": proof["postcard_bytes"],
                   "stark_flat_bytes": proof["flat_bytes"], "size_sweep_flat_bytes": p[which]["stark_flat_bytes"],
                   "prove_ms_8core": proof["prove_ms"],
                   "pcs": rep}
            jl_append(out, rec)
            print(key, proof["verified"], proof["flat_bytes"], p[which]["stark_flat_bytes"],
                  rep["charged_gas_max"], rep["gas_spread"], rep["mutations"], flush=True)


def cmd_decompose(_):
    """What the LogUp tree and the register file's extra columns each cost, at the LogUp bus's
    g26 gas-cheapest FRI setting: the bus layout, the bus layout without its permutation tree,
    and the register-file layout, each over three openings."""
    global DEPLOY
    DEPLOY = deploy_inputs()
    picks = json.load(open(f"{RES}/picks.json"))
    shape_recs = {r["design"]: r for r in jl_read(f"{RES}/shapes.jsonl")}
    bus, reg = shape_recs["logup-bus"], shape_recs["register-file"]
    no_tree = dict(bus, exporter_batches=[b for i, b in enumerate(bus["exporter_batches"]) if i != 2])
    out = f"{RES}/decompose.jsonl"
    done = {r["key"] for r in jl_read(out)}
    for prof in PROFILES:
        fri = picks[f"logup-bus/{prof}/g26"]["cheapest_gas"]["fri"]
        for label, rec in (("bus", bus), ("bus-without-lookup-tree", no_tree), ("register-file", reg)):
            key = f"{prof}/{label}"
            if key in done:
                continue
            rep = measure_gas(rec, fri, seeds=(1, 2, 3))
            jl_append(out, {"key": key, "profile": prof, "layout": label, "fri": fri,
                            "exporter_batches": rec["exporter_batches"], "calldata_bytes": rep["bytes_max"],
                            "pcs_charged_gas": rep["charged_gas_max"], "pcs_gas_used_median": rep["gas_used_median"]})
            print(key, rec["exporter_batches"], rep["bytes_max"], rep["charged_gas_max"], flush=True)


LEAN_FRI = f"{W}/target12/release/lean-fri"
EXPORTER12 = f"{W}/target12/release/monad-pq-prover"
REPO12 = f"{W}/repo12"
EXT = 5


def lean_layout(n, d, q):
    """Experiment 12's LeanZK layout (`research/lean-zk/prover/src/lean.rs`, Layout::new)."""
    r_t, r_q = 2 * (q + 2 * EXT), 2 * (q + EXT)
    coeffs = (d - 1) * n + r_t + 2 - d
    return {"random_rows": r_t, "quotient_masks": r_q, "chunks": -(-coeffs // (n - r_q))}


def lean_request(shape, rows_used, aux, fri, target, q):
    d = shape["degree"]
    h = shape["log_height"]
    while rows_used + 2 * (q + 2 * EXT) + 1 > (1 << h):
        h += 1
    lay = lean_layout(1 << h, d, q)
    width = shape["main_width"] + aux * EXT
    batched = 2 * width + (lay["chunks"] + 1) * EXT
    req = {"log_height": h, "width": width, "preprocessed_width": 0, "degree": d,
           "constraints": shape["constraints"], "ext": EXT, "log_blowup": fri["log_blowup"],
           "pow_bits": fri["query_pow_bits"], "side_pow_bits": fri["side_pow_bits"],
           "commit_pow_bits": fri["commit_pow_bits"], "max_log_arity": fri["max_log_arity"],
           "log_final_poly_len": fri["log_final_poly_len"], "target": float(target),
           "lean": {"quotient_chunks": 1 << (lay["chunks"] - 1).bit_length(), "batched": batched,
                    "random_rows": True}}
    return req, lay, h


def cmd_lean(_):
    """LeanZK reference at each HidingFriPcs gas-cheapest pick's FRI setting (g26), with the
    query count re-solved for the LeanZK layout. Proofs are experiment 12's LeanZK prover over
    a proxy AIR of the design's shape (width, LogUp aux columns, degree, constraint count),
    not of the Keccak AIR itself: sizes and gas are representative, prover time is not."""
    import monad_bench as mb  # noqa: E402
    sys.path.insert(0, f"{REPO}/scripts")
    import bench_fixtures as bf  # noqa: E402
    picks = json.load(open(f"{RES}/picks.json"))
    shape_recs = {r["design"]: r for r in jl_read(f"{RES}/shapes.jsonl")}
    art = json.load(open(f"{REPO12}/out/HidingFriVerifier.sol/HidingFriVerifier.json"))
    bytecode = art["bytecode"]["object"]
    sel = bytes.fromhex(run(["cast", "sig", "verifyOpening(bytes32,bytes32[],bytes,bytes)"]).strip()[2:])
    out = f"{RES}/lean.jsonl"
    done = {r["key"] for r in jl_read(out)}
    for k, p in sorted(picks.items()):
        design, prof, preset = k.split("/")
        if preset != "g26":
            continue
        if k in done:
            continue
        pick = p["cheapest_gas"]
        shape = shape_recs[design]["shape"]
        aux = shape["lookup_columns"] + 1 if shape["lookup_columns"] else 0
        rows_used = PERMS * 24 * (16 if design != "wide" else 1)
        q = pick["fri"]["num_queries"]
        for _ in range(6):
            req, lay, h = lean_request(shape, rows_used, aux, pick["fri"], PROFILES[prof], q)
            ans = json.loads(run([LEAN_FRI, "queries"], input=json.dumps(req)).splitlines()[0])
            if ans["num_queries"] == q:
                break
            q = ans["num_queries"]
        fri = dict(pick["fri"], num_queries=q)
        req, lay, h = lean_request(shape, rows_used, aux, fri, PROFILES[prof], q)
        proof = json.loads(run([LEAN_FRI, "lean-prove", "--log-height", h, "--width", shape["main_width"],
                                "--degree", shape["degree"], "--constraints", shape["constraints"], "--ext", EXT,
                                "--aux", aux, "--log-blowup", fri["log_blowup"], "--queries", q,
                                "--pow", 0, "--side-pow", 0, "--commit-pow", 0,
                                "--arity", fri["max_log_arity"], "--final-log", fri["log_final_poly_len"]]))
        widths, points = [shape["main_width"]], [2]
        if aux:
            widths.append(aux * EXT)
            points.append(2)
        widths.append((lay["chunks"] + 1) * EXT)
        points.append(1)
        with tempfile.TemporaryDirectory() as tmp:
            run([EXPORTER12, "--pcs", "lean", "--digest-bytes", 32, "--log-height", h,
                 "--widths", ",".join(map(str, widths)), "--points", ",".join(map(str, points)),
                 "--log-blowup", fri["log_blowup"], "--max-log-arity", fri["max_log_arity"],
                 "--log-final-poly", fri["log_final_poly_len"], "--queries", q,
                 "--batch-pow", fri["side_pow_bits"], "--commit-pow", fri["commit_pow_bits"],
                 "--query-pow", fri["query_pow_bits"], "--seed", 7, "--out-dir", tmp])
            fx = json.load(open(f"{tmp}/fixture.json"))
        cfg = fx["config"]
        ctor = run(["cast", "abi-encode",
                    "f((uint256,bool,uint256,uint256,uint256,uint256,uint256,uint256,uint256,uint256,uint256[],uint256[],uint256[],bytes,bytes))",
                    "(" + ",".join([
                        str(cfg["random_codewords"]), str(cfg["trace_doubling"]).lower(), str(cfg["digest_bytes"]),
                        str(cfg["log_trace_height"]), str(cfg["log_blowup"]), str(cfg["log_final_poly_len"]),
                        str(cfg["num_queries"]), str(cfg["batch_pow_bits"]), str(cfg["commit_pow_bits"]),
                        str(cfg["query_pow_bits"]),
                        "[" + ",".join(map(str, cfg["public_widths"])) + "]",
                        "[" + ",".join(map(str, cfg["num_points"])) + "]",
                        "[" + ",".join(map(str, cfg["log_arities"])) + "]",
                        cfg["pcs_seed"], cfg["fri_seed"]]) + ")"]).strip()
        initcode = bytes.fromhex(bytecode[2:] + ctor[2:])
        data = bf.encode_verify_opening(sel, fx)
        try:
            rep = mb.measure(initcode, [data], mutations=0)
        except RuntimeError:  # over the per-transaction gas cap (`wide`)
            tx = uncapped_gas(initcode, data)
            rep = {"bytes_max": len(data), "charged_gas_max": tx["charged_gas"], "gas_used_max": tx["gas_used"],
                   "deployment": {"runtime_bytes": None}}
        rep["exceeds_tx_gas_cap"] = rep["charged_gas_max"] > MONAD_TX_GAS_CAP
        rec = {"key": k, "design": design, "profile": prof, "preset": preset, "fri": fri,
               "log_height": h, "layout": lay, "aux_ef_columns": aux, "proxy_proof": {
                   kk: proof[kk] for kk in ("proofs",) if kk in proof},
               "security": ans, "pcs_widths": widths, "pcs_points": points,
               "calldata_bytes": rep["bytes_max"], "pcs_charged_gas": rep["charged_gas_max"],
               "pcs_gas_used": rep["gas_used_max"], "runtime_bytes": rep["deployment"]["runtime_bytes"],
               "over_tx_gas_cap": rep["exceeds_tx_gas_cap"]}
        jl_append(out, rec)
        pp = proof["proofs"][0]
        print(k, "h", h, "q", q, "chunks", lay["chunks"], "bytes", pp.get("postcard_bytes"),
              "verified", pp.get("verified"), "gas", rep["charged_gas_max"], flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["shapes", "queries", "sizes", "gas", "gas-uncapped", "picks", "verify",
                                     "decompose", "lean"])
    ap.add_argument("--design")
    args = ap.parse_args()
    os.makedirs(RES, exist_ok=True)
    sys.path.insert(0, f"{REPO}/scripts")
    {"shapes": cmd_shapes, "queries": cmd_queries, "sizes": cmd_sizes, "gas": cmd_gas, "gas-uncapped": cmd_gas_uncapped,
     "picks": cmd_picks,
     "verify": cmd_verify, "decompose": cmd_decompose, "lean": cmd_lean}[args.step](args)


if __name__ == "__main__":
    main()
