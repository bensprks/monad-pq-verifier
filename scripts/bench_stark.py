#!/usr/bin/env python3
"""Local Monad gas benchmark for generated uni-STARK verifiers (`anvil --network monad`).

For each fixture directory written by `monad-pq-stark` (default: every
`test/fixtures/stark/*/`), deploys the generated verifier named in the fixture
from `out/<Contract>.sol/<Contract>.json` and:

- checks that every exported proof is accepted by `verify(uint32[],bytes)`;
- sends each proof as a transaction and reports Monad charged gas (`gas_limit`
  billing), `gas_used` min/median/max and the spread across independent proofs;
- checks rejection of random byte flips inside the proof, of every public input
  plus one, and of every 4-byte little-endian field element re-encoded as `x + p`
  (from `layout.json` when present, else the STARK-level sections only);
- deploys a plain `HidingFriVerifier` with the PCS layout the STARK verifier pins
  and verifies the fixture's PCS opening there, so the PCS share of execution gas
  is measured directly and the STARK-side share (transcript, constraints,
  quotient recomposition, claim assembly) is the difference. STARK verifiers do
  not expose `verifyOpening` themselves.

Calldata is ABI-encoded in Python, so large proofs never hit argv size limits.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import monad_bench as mb  # noqa: E402
from bench_fixtures import encode_constructor  # noqa: E402

P = 0x7F000001
STARK_FIELD_SECTIONS = (
    "ood_pow",
    "opened_random",
    "opened_trace_local",
    "opened_trace_next",
    "opened_quotient",
    "opened_aux_local",
    "opened_aux_next",
)


def _word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _encode_bytes(data: bytes) -> bytes:
    return _word(len(data)) + data + b"\x00" * ((-len(data)) % 32)


def _selector(sig: str) -> bytes:
    out = subprocess.check_output(["cast", "sig", sig], text=True).strip()
    return bytes.fromhex(out[2:])


def encode_verify(selector: bytes, public_inputs: list[int], proof: bytes) -> tuple[bytes, int, int]:
    """ABI-encodes verify(uint32[],bytes); returns calldata and the offsets of inputs and proof."""
    pis = _word(len(public_inputs)) + b"".join(_word(v) for v in public_inputs)
    head = _word(64) + _word(64 + len(pis))
    data = selector + head + pis + _encode_bytes(proof)
    pi_off = 4 + 64 + 32
    proof_off = 4 + 64 + len(pis) + 32
    return data, pi_off, proof_off


def pcs_claims(fx: dict, proof: bytes) -> bytes:
    """`HidingFriVerifier` claims blob (per matrix and point: the point, then the claimed values).

    JSON fixtures carry it; `.bin` fixtures carry only the two points, and the values are the proof's
    opened sections in the same order.
    """
    pcs = fx["pcs"]
    if "claims" in pcs:
        return bytes.fromhex(pcs["claims"][2:])
    pts = bytes.fromhex(pcs["points"][2:])
    zeta, zeta_next = pts[:20], pts[20:40]
    sec = fx["sections"]

    def values(name: str) -> bytes:
        start, end = sec[name]
        return proof[start:end]

    out = zeta + values("opened_random") + zeta + values("opened_trace_local")
    if "opened_trace_next" in sec:
        out += zeta_next + values("opened_trace_next")
    quotient = values("opened_quotient")
    for i in range(fx["config"]["num_quotient_chunks"]):
        out += zeta + quotient[100 * i:100 * (i + 1)]
    if "opened_aux_local" in sec:
        out += zeta + values("opened_aux_local") + zeta_next + values("opened_aux_next")
    return out


def encode_verify_opening(selector: bytes, fx: dict, proof: bytes) -> bytes:
    pcs = fx["pcs"]
    state = bytes.fromhex(pcs["transcript_state"][2:])
    coms = [bytes.fromhex(c[2:]) for c in pcs["commitments"]]
    coms_enc = _word(len(coms)) + b"".join(coms)
    claims = _encode_bytes(pcs_claims(fx, proof))
    pcs_proof = _encode_bytes(proof[pcs["proof_offset"]:])
    off_coms = 128
    off_claims = off_coms + len(coms_enc)
    off_proof = off_claims + len(claims)
    head = state + _word(off_coms) + _word(off_claims) + _word(off_proof)
    return selector + head + coms_enc + claims + pcs_proof


def _fmt(v: int | None, missing: str) -> str:
    return missing if v is None else f"{v:,}"


def pcs_config(cfg: dict) -> dict:
    """`HidingFriVerifier.Config` of the PCS layout `UniStarkVerifier._pcsConfig` builds."""
    k = cfg["num_quotient_chunks"]
    aux = cfg.get("aux_width", 0)
    keep = (
        "log_trace_height", "log_blowup", "log_final_poly_len", "num_queries", "batch_pow_bits",
        "commit_pow_bits", "query_pow_bits", "log_arities", "pcs_seed", "fri_seed",
    )
    return {
        **{key: cfg[key] for key in keep},
        "public_widths": [5, cfg["trace_width"]] + [5] * k + ([5 * aux] if aux else []),
        "num_points": [1, 2 if cfg["opens_next_row"] else 1] + [1] * k + ([2] if aux else []),
        "matrices_per_commitment": [1, 1, k] + ([1] if aux else []),
    }


def stark_layout(fx: dict) -> list[dict]:
    out = []
    for name in STARK_FIELD_SECTIONS:
        if name in fx["sections"]:
            start, end = fx["sections"][name]
            out.extend({"offset": o, "size": 4, "modulus": P, "endian": "le"} for o in range(start, end, 4))
    return out


def noncanonical_variants(data: bytes, proof_off: int, layout: list[dict], limit: int | None):
    produced = 0
    for f in layout:
        assert f["size"] == 4 and f.get("endian") == "le" and int(f["modulus"]) == P
        off = proof_off + f["offset"]
        x = int.from_bytes(data[off:off + 4], "little")
        assert x < P
        out = bytearray(data)
        out[off:off + 4] = (x + P).to_bytes(4, "little")
        yield bytes(out)
        produced += 1
        if limit is not None and produced >= limit:
            return


def proof_mutations(data: bytes, proof_off: int, proof_len: int, count: int, seed: int):
    rng = random.Random(seed)
    for _ in range(count):
        i = proof_off + rng.randrange(proof_len)
        out = bytearray(data)
        out[i] ^= rng.randrange(1, 256)
        yield bytes(out)


def run_tx(node: mb.Node, addr: str, data: bytes, headroom_pct: float) -> dict:
    tx = node.transact(addr, data, headroom_pct)
    stats = mb.calldata_stats(data)
    floor_binds = tx["gas_used"] == stats["floor_gas"]
    return {
        "calldata_bytes": stats["bytes"],
        "floor_gas": stats["floor_gas"],
        "gas_used": tx["gas_used"],
        "charged_gas": tx["charged_gas"],
        "floor_binds": floor_binds,
        "execution_gas": None if floor_binds else tx["gas_used"] - stats["standard_intrinsic_gas"],
    }


def bench_fixture(fx_dir: Path, args, sel_verify: bytes, sel_open: bytes, pcs_artifact: dict) -> dict:
    fx = json.loads((fx_dir / "fixture.json").read_text(encoding="utf-8"))
    contract = fx["contract"]
    art_path = ROOT / "out" / f"{contract}.sol" / f"{contract}.json"
    if not art_path.is_file():
        raise SystemExit(f"missing {art_path.relative_to(ROOT)}; build the generated verifier first")
    artifact = json.loads(art_path.read_text(encoding="utf-8"))
    initcode = bytes.fromhex(artifact["bytecode"]["object"][2:])
    pcs_initcode = bytes.fromhex(pcs_artifact["bytecode"]["object"][2:]) + encode_constructor(
        pcs_artifact, pcs_config(fx["config"])
    )

    layout_path = fx_dir / "layout.json"
    if layout_path.is_file():
        layout = json.loads(layout_path.read_text(encoding="utf-8"))
        layout_source = "layout.json (full proof)"
    else:
        layout = stark_layout(fx)
        layout_source = "STARK sections only"

    if "proofs" in fx:
        statements = [(p["public_inputs"], (fx_dir / p["file"]).read_bytes()) for p in fx["proofs"]]
    else:
        statements = [(fx["public_inputs"], bytes.fromhex(fx["proof"][2:]))]
        statements += [(m["public_inputs"], bytes.fromhex(m["proof"][2:])) for m in fx.get("more_proofs", [])]
    encoded = [encode_verify(sel_verify, pis, proof) for pis, proof in statements]

    with mb.local_monad() as node:
        dep = node.deploy(initcode)
        addr = dep["contract_address"]
        for i, (data, _, _) in enumerate(encoded):
            if not node.call_ok(addr, data):
                raise RuntimeError(f"{fx_dir.name}: valid proof {i} rejected")

        first, pi_off, proof_off = encoded[0]
        first_proof = statements[0][1]
        flips = list(proof_mutations(first, proof_off, len(first_proof), args.mutations, args.seed))
        flips_rej = sum(1 for m in flips if not node.call_ok(addr, m))

        pi_variants = []
        for j, v in enumerate(statements[0][0]):
            out = bytearray(first)
            out[pi_off + 32 * j:pi_off + 32 * (j + 1)] = _word((v + 1) % P)
            pi_variants.append(bytes(out))
        pi_rej = sum(1 for m in pi_variants if not node.call_ok(addr, m))

        nc = list(noncanonical_variants(first, proof_off, layout, args.noncanonical_limit))
        nc_rej = sum(1 for m in nc if not node.call_ok(addr, m))

        runs = [run_tx(node, addr, data, args.headroom) for data, _, _ in encoded]

        pcs_addr = node.deploy(pcs_initcode)["contract_address"]
        pcs_call = encode_verify_opening(sel_open, fx, first_proof)
        if node.call_ok(addr, pcs_call):
            raise RuntimeError(f"{fx_dir.name}: STARK verifier exposes verifyOpening")
        if not node.call_ok(pcs_addr, pcs_call):
            raise RuntimeError(f"{fx_dir.name}: PCS opening rejected by the plain HidingFriVerifier")
        pcs_run = run_tx(node, pcs_addr, pcs_call, args.headroom)

    used = sorted(r["gas_used"] for r in runs)
    mid = len(used) // 2
    stark_exec = runs[0]["execution_gas"]
    pcs_exec = pcs_run["execution_gas"]
    cfg = fx["config"]
    return {
        "fixture": str(fx_dir.relative_to(ROOT)) if fx_dir.is_relative_to(ROOT) else str(fx_dir),
        "air": fx["air"],
        "contract": contract,
        "command": fx["command"],
        "config": cfg,
        "proof_bytes": fx["proof_bytes"],
        "deployment": {
            "gas_used": dep["gas_used"],
            "runtime_bytes": dep["runtime_bytes"],
            "exceeds_code_limit": dep["runtime_bytes"] > mb.MONAD_CODE_SIZE_LIMIT,
        },
        "proofs_measured": len(runs),
        "calldata_bytes_max": max(r["calldata_bytes"] for r in runs),
        "gas_used_min": used[0],
        "gas_used_median": used[mid] if len(used) % 2 else (used[mid - 1] + used[mid]) // 2,
        "gas_used_max": used[-1],
        "gas_spread": used[-1] - used[0],
        "gas_spread_pct": round(100.0 * (used[-1] - used[0]) / used[0], 2),
        "charged_gas_max": max(r["charged_gas"] for r in runs),
        "execution_gas_max": max((r["execution_gas"] for r in runs if r["execution_gas"] is not None), default=None),
        "exceeds_tx_gas_cap": max(r["charged_gas"] for r in runs) > mb.MONAD_TX_GAS_CAP,
        "runs": runs,
        "split_first_proof": {
            "stark_execution_gas": stark_exec,
            "pcs_only_execution_gas": pcs_exec,
            "pcs_only_charged_gas": pcs_run["charged_gas"],
            "derived_stark_side_execution_gas": None if stark_exec is None or pcs_exec is None else stark_exec - pcs_exec,
        },
        "rejection": {
            "proof_byte_flips": {"tried": len(flips), "rejected": flips_rej},
            "public_input_plus_one": {"tried": len(pi_variants), "rejected": pi_rej},
            "noncanonical_x_plus_p": {"tried": len(nc), "rejected": nc_rej, "layout": layout_source},
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("fixture_dirs", nargs="*", type=Path, help="default: test/fixtures/stark/*/")
    ap.add_argument("--mutations", type=int, default=32, help="random byte flips inside the proof")
    ap.add_argument("--noncanonical-limit", type=int, default=None, help="cap on x+p variants per fixture")
    ap.add_argument("--headroom", type=float, default=0.0, help="gas_limit headroom over the estimate, in percent")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--json-out", type=Path, help="write all results as JSON")
    ap.add_argument("--summary-md", help="append a Markdown table (defaults to $GITHUB_STEP_SUMMARY)")
    args = ap.parse_args()

    dirs = args.fixture_dirs or sorted(p.parent for p in (ROOT / "test" / "fixtures" / "stark").glob("*/fixture.json"))
    if not dirs:
        raise SystemExit("no uni-STARK fixtures found")
    pcs_art_path = ROOT / "out" / "HidingFriVerifier.sol" / "HidingFriVerifier.json"
    if not pcs_art_path.is_file():
        raise SystemExit("missing compiled HidingFriVerifier artifact; run `forge build` first")
    pcs_artifact = json.loads(pcs_art_path.read_text(encoding="utf-8"))
    sel_verify = _selector("verify(uint32[],bytes)")
    sel_open = _selector("verifyOpening(bytes32,bytes32[],bytes,bytes)")

    results, failed = [], False
    rows = [
        "### Local Monad uni-STARK benchmark",
        "",
        "| Fixture | Rows × width | Proof (B) | Proofs | Charged gas (max) | Spread | PCS-only exec | STARK-side exec (derived) | Rejected: flips · PI+1 · x+p |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for d in dirs:
        d = d.resolve()
        r = bench_fixture(d, args, sel_verify, sel_open, pcs_artifact)
        results.append(r)
        rej = r["rejection"]
        ok = all(v["tried"] == v["rejected"] for v in rej.values())
        failed |= not ok
        rej_str = " · ".join(f"{v['rejected']}/{v['tried']}" for v in rej.values())
        split = r["split_first_proof"]
        cfg = r["config"]
        rows.append(
            f"| `{d.name}` | 2^{cfg['log_trace_height']} × {cfg['trace_width']} | {r['proof_bytes']:,} | "
            f"{r['proofs_measured']} | {r['charged_gas_max']:,} | {r['gas_spread_pct']}% | "
            f"{_fmt(split['pcs_only_execution_gas'], 'floor-bound')} | "
            f"{_fmt(split['derived_stark_side_execution_gas'], 'n/a')} | {rej_str} |"
        )
        print(
            f"{'PASS' if ok else 'FAIL'}  {d.name:16s} proof={r['proof_bytes']:7,d} B  proofs={r['proofs_measured']:2d}  "
            f"charged_max={r['charged_gas_max']:10,d}  spread={r['gas_spread_pct']:5.2f}%  "
            f"pcs_exec={split['pcs_only_execution_gas']}  stark_side_exec={split['derived_stark_side_execution_gas']}  "
            f"rejected(flips · pi+1 · x+p)={rej_str}"
        )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    summary_path = args.summary_md or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
