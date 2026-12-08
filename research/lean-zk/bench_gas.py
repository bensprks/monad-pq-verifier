#!/usr/bin/env python3
"""On-chain PCS gas for the gas-cheapest frontier points: Plonky3 hiding layout against
the LeanZK layout, measured on a local Monad node with the repo's monad_bench.py.

    python3 bench_gas.py <repo> <lean_model.json> <outdir>   [BUDGETS=cheapest_avg_15s,avg_15s_a8]
                                                             [SAME_CONFIG_D25=1]

For each sweep key in BUDGETS and each (design, profile) it exports one PCS opening per
variant with the repo's exporter at the sweep's FRI parameters, deploys HidingFriVerifier
pinned to it, and measures the verification transaction. `-d25` variants use 25-byte
Merkle digests. With SAME_CONFIG_D25=1 it also measures each 100-bit `baseline` and `lean`
pick with 25-byte digests at that pick's own FRI parameters (`-d25-same`): the sweep's
`-d25` picks are chosen separately and can land on other parameters.

Batches mirror each layout's commitments:
  baseline  R (ext, 1 point), trace (w, 2), lookup (aux·ext, 2), quotient chunks in
            one matrix (chunks·2·ext − ext public columns, so with the exporter's own
            `ext` random codewords it has the baseline's column count; one salt per
            leaf instead of one per chunk matrix), all with random codewords.
  lean      trace (w, 2), lookup (aux·ext, 2), quotient chunks + R ((c + 1)·ext, 1).
"""

import json
import math
import os
import subprocess
import sys

EXT = 5


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode:
        sys.exit(f"{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} failed ({r.returncode}):\n{r.stderr[-4000:]}")
    return r.stdout


def word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def dynamic(data: bytes) -> bytes:
    return word(len(data)) + data + b"\0" * (-len(data) % 32)


def verify_opening_calldata(selector: str, state: str, commitments: list[str], claims: str, proof: str) -> str:
    """ABI-encodes verifyOpening(bytes32,bytes32[],bytes,bytes) (proofs exceed argv limits for `cast`)."""
    coms = word(len(commitments)) + b"".join(bytes.fromhex(c[2:]) for c in commitments)
    cl, pr = dynamic(bytes.fromhex(claims[2:])), dynamic(bytes.fromhex(proof[2:]))
    head = bytes.fromhex(state[2:]) + word(128) + word(128 + len(coms)) + word(128 + len(coms) + len(cl))
    return selector + (head + coms + cl + pr).hex()


def batches(c, design):
    d, aux = design["degree"], design["aux"]
    w = c["width"]
    if c["variant"].startswith("baseline"):
        chunks = (1 << math.ceil(math.log2(max(d, 2)))) * 2
        widths, points = [EXT, w], [1, 2]
        if aux:
            widths.append(aux * EXT)
            points.append(2)
        widths.append(chunks * 2 * EXT - EXT)
        points.append(1)
        return widths, points
    chunks = c["chunks"]
    widths, points = [w], [2]
    if aux:
        widths.append(aux * EXT)
        points.append(2)
    widths.append((chunks + 1) * EXT)
    points.append(1)
    return widths, points


def main():
    repo, model, outdir = sys.argv[1:4]
    os.makedirs(outdir, exist_ok=True)
    data = json.load(open(model))
    designs = {
        "state-floor": {"degree": 2, "aux": 0},
        "keccak-air-reshaped": {"degree": 3, "aux": 2},
        "zisk-narrow": {"degree": 3, "aux": 2},
    }
    exporter = os.environ.get("EXPORTER", os.path.join(repo, "prover", "target", "release", "monad-pq-prover"))
    artifact = json.load(open(os.path.join(repo, "out", "HidingFriVerifier.sol", "HidingFriVerifier.json")))
    bytecode = artifact["bytecode"]["object"]
    selector = run(["cast", "sig", "verifyOpening(bytes32,bytes32[],bytes,bytes)"]).strip()
    results = []
    only = os.environ.get("ONLY")
    budgets = os.environ.get("BUDGETS", "cheapest_avg_15s,avg_15s_a8").split(",")
    variants = ("baseline", "lean", "baseline-d25", "lean-d25")
    picks = [c for c in data["best"]
             if c["key"][0] in budgets and c["variant"] in variants and c["ext"] == EXT]
    if os.environ.get("SAME_CONFIG_D25"):
        picks += [dict(c, variant=c["variant"] + "-d25-same") for c in picks
                  if c["variant"] in ("baseline", "lean") and c["profile"] == "100"]
    for c in picks:
        name = f"{c['key'][0]}-{c['design']}-{c['profile']}-{c['variant']}"
        if only and only not in name:
            continue
        design = designs[c["design"]]
        lean = c["variant"].startswith("lean")
        digest = 25 if "-d25" in c["variant"] else 32
        if lean:
            d = design["degree"]
            n = 2 ** c["log_height"]
            q = c["fri"]["num_queries"]
            r_t, r_q = 2 * (q + 2 * EXT), 2 * (q + EXT)
            c["chunks"] = math.ceil(((d - 1) * n + r_t + 1) / (n - r_q))
        f = c["fri"]
        widths, points = batches(c, design)
        fx = os.path.join(outdir, f"{name}.json")
        if not os.path.exists(fx):
            args = [exporter, "--pcs", "lean" if lean else "hiding", "--digest-bytes", digest,
                    "--log-height", c["log_height"], "--widths", ",".join(map(str, widths)),
                    "--points", ",".join(map(str, points)), "--log-blowup", f["log_blowup"],
                    "--max-log-arity", f["max_log_arity"], "--log-final-poly", int(math.log2(f["final_poly_len"])),
                    "--queries", f["num_queries"], "--batch-pow", f["side_pow_bits"],
                    "--commit-pow", f["commit_pow_bits"], "--query-pow", f["pow_bits"], "--seed", 7]
            out = run([str(a) for a in args])
            open(fx, "w").write(out)
        fixture = json.load(open(fx))
        cfg = fixture["config"]
        assert cfg["log_arities"] == c["size"]["rounds"], (cfg["log_arities"], c["size"]["rounds"])
        ctor = run(["cast", "abi-encode",
                    "f((uint256,bool,uint256,uint256,uint256,uint256,uint256,uint256,uint256,uint256,uint256[],uint256[],uint256[],bytes,bytes))",
                    "(" + ",".join([
                        str(cfg["random_codewords"]), str(cfg["trace_doubling"]).lower(), str(cfg["digest_bytes"]),
                        str(cfg["log_trace_height"]),
                        str(cfg["log_blowup"]), str(cfg["log_final_poly_len"]), str(cfg["num_queries"]),
                        str(cfg["batch_pow_bits"]), str(cfg["commit_pow_bits"]), str(cfg["query_pow_bits"]),
                        "[" + ",".join(map(str, cfg["public_widths"])) + "]",
                        "[" + ",".join(map(str, cfg["num_points"])) + "]",
                        "[" + ",".join(map(str, cfg["log_arities"])) + "]",
                        cfg["pcs_seed"], cfg["fri_seed"]]) + ")"]).strip()
        init = os.path.join(outdir, f"{name}.init.hex")
        open(init, "w").write(bytecode + ctor[2:])
        calldata = verify_opening_calldata(selector, fixture["transcript_state"], fixture["commitments"],
                                           fixture["claims"], fixture["proof"])
        call = os.path.join(outdir, f"{name}.call.hex")
        open(call, "w").write(calldata)
        report = json.loads(run([sys.executable, "-I", os.path.join(repo, "scripts", "monad_bench.py"),
                                 "--contract", init, "--calldata", call, "--mutations", "8"], cwd=repo))
        rec = {"name": name, "key": c["key"], "design": c["design"], "profile": c["profile"], "variant": c["variant"],
               "widths": widths, "points": points, "fri": f, "log_height": c["log_height"],
               "proof_bytes": fixture["proof_bytes"], "claims_bytes": fixture["claims_bytes"],
               "calldata_bytes": report["bytes_max"],
               "model_bytes": None if c["variant"].endswith("-same") else c["size"]["bytes"],
               "model_gas": c.get("gas"), "monad": report}
        results.append(rec)
        print(f"{name:58s} calldata {report['bytes_max']:7d} B  gas_used {report['gas_used_max']:>10,}  "
              f"execution {report['execution_gas_max'] or 0:>10,}  "
              f"mutations rejected {report['mutations']['rejected']}/{report['mutations']['tried']}", flush=True)
    json.dump(results, open(os.path.join(outdir, "gas.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
