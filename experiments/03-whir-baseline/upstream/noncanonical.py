#!/usr/bin/env python3
"""Non-canonical field-element check for the sol-whir-p3 KoalaBear-quintic native verifier.

For every base-field word in the WHRB blob (or a uniform sample), replace x by
x + p in the word's own byte order and check that verify(bytes32,bytes)
rejects the call. The blob mixes little-endian (transcript-native) and
big-endian sections, so the harness's big-endian-only --field-layout cannot
cover it; this script reuses the harness's node helpers (harness/evm.py:
local_node, Node.deploy, Node.rpc) without modifying them.

The section table follows the layout documented in upstream
script/quintic_transport.py (sections_from_header). Digests, the header and
the expected-commitment argument are not field elements and are skipped.

Usage:
  noncanonical.py --repo <monad-pq-verifier checkout> --contract <forge artifact>
      --calldata <hex> [--calldata ...] --network monad|ethereum|both
      [--sample N --seed S] --out result.json [--layout-out layout.json]
      [--layout-be-out layout_be.json]
"""

from __future__ import annotations

import argparse
import json
import os
import random
import struct
import subprocess
import sys
import time

P = 2**31 - 2**24 + 1  # KoalaBear, 0x7f000001
BLOB_OFFSET = 4 + 32 * 3  # selector, commitment, bytes offset, bytes length

# (name, length in bytes, kind). kind: header/digest (skipped), be/le (u32 words).
def sections(blob: bytes) -> list[tuple[str, int, int, str]]:
    assert blob[:4] == b"WHRB", "not a WHRB blob"
    decomm = struct.unpack(">4H", blob[10:18])
    out = []
    cursor = 0

    def add(name, length, kind):
        nonlocal cursor
        out.append((name, cursor, length, kind))
        cursor += length

    add("header", 18, "header")
    add("statement_point", 440, "be")
    add("statement_evaluation", 20, "be")
    add("initial_commitment", 20, "digest")
    add("initial_ood", 20, "le")
    add("initial_sumcheck", 160, "le")
    add("initial_sumcheck_pow", 16, "le")
    for r, q in enumerate((38, 31, 19)):
        add(f"round{r}_commitment", 20, "digest")
        add(f"round{r}_ood", 20, "le")
        add(f"round{r}_pow", 4, "le")
        # Round 0 opens base-field rows (4 B per entry); later rounds open ext5 rows (20 B).
        add(f"round{r}_rows", q * 16 * (4 if r == 0 else 20), "be")
        add(f"round{r}_decommitments", decomm[r] * 20, "digest")
        add(f"round{r}_sumcheck", 160, "le")
        add(f"round{r}_sumcheck_pow", 16, "le")
    add("final_polynomial", 1280, "be")
    add("final_pow", 4, "le")
    add("final_rows", 14 * 16 * 20, "be")
    add("final_decommitments", decomm[3] * 20, "digest")
    add("final_sumcheck", 240, "le")
    assert cursor == len(blob), f"layout covers {cursor} bytes, blob has {len(blob)}"
    return out


def field_layout(calldata: bytes) -> list[dict]:
    blob_len = int.from_bytes(calldata[68:100], "big")
    blob = calldata[BLOB_OFFSET:BLOB_OFFSET + blob_len]
    elements = []
    for name, off, length, kind in sections(blob):
        if kind not in ("be", "le"):
            continue
        assert length % 4 == 0
        for i in range(0, length, 4):
            word = blob[off + i:off + i + 4]
            x = int.from_bytes(word, "big" if kind == "be" else "little")
            elements.append({
                "offset": BLOB_OFFSET + off + i,  # into the full calldata
                "size": 4,
                "modulus": P,
                "endian": "big" if kind == "be" else "little",
                "section": name,
                "canonical": x < P,
            })
    return elements


def reencode(calldata: bytes, el: dict) -> bytes:
    off, size, order = el["offset"], el["size"], el["endian"]
    x = int.from_bytes(calldata[off:off + size], order)
    y = x + el["modulus"]
    assert y < 1 << (8 * size)
    out = bytearray(calldata)
    out[off:off + size] = y.to_bytes(size, order)
    return bytes(out)


def error_selectors(artifact: dict) -> dict:
    # Errors raised from inline assembly (e.g. MerkleVerifier.FieldElementOutOfRange)
    # are absent from the ABI, so list them explicitly.
    sigs = ["Error(string)", "Panic(uint256)", "FieldElementOutOfRange(uint256)",
            "BaseFieldElementOutOfRange(uint256)"]
    for e in artifact["abi"]:
        if e["type"] == "error":
            sigs.append(e["name"] + "(" + ",".join(i["type"] for i in e["inputs"]) + ")")
    # Raw selector hard-coded in WhirVerifierUtils5._hashAndEvaluateBaseRow16Blob's
    # revertField(x); its error name is not in the sources.
    out = {"0xf512b678": "revertField_0xf512b678(uint256)"}
    for s in sigs:
        sel = subprocess.run(["cast", "sig", s], capture_output=True, text=True, check=True).stdout.strip()
        out[sel.lower()] = s
    return out


def call(node, evm, to: str, data: bytes):
    """Return (accepted, reason) for an eth_call."""
    try:
        node.rpc("eth_call", {"from": node.sender, "to": to, "data": "0x" + data.hex()}, "latest")
        return True, None
    except evm.RpcError as e:
        try:
            err = json.loads(e.args[0])
        except Exception:
            return False, "unparsed"
        data_hex = err.get("data")
        if isinstance(data_hex, dict):
            data_hex = data_hex.get("data")
        if isinstance(data_hex, str) and data_hex.startswith("0x") and len(data_hex) >= 10:
            return False, data_hex
        return False, "msg:" + str(err.get("message"))[:120]


def classify(reason: str, selectors: dict) -> str:
    if reason is None:
        return "accepted"
    if not reason.startswith("0x"):
        return reason
    sel = reason[:10].lower()
    name = selectors.get(sel, sel)
    if name == "Error(string)":
        raw = bytes.fromhex(reason[2:])
        n = int.from_bytes(raw[36:68], "big")
        return "Error(" + raw[68:68 + n].decode(errors="replace") + ")"
    return name.split("(")[0]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, help="monad-pq-verifier checkout (for harness/evm.py)")
    ap.add_argument("--contract", required=True, help="forge artifact JSON")
    ap.add_argument("--calldata", action="append", required=True, help="calldata hex file (repeatable)")
    ap.add_argument("--network", choices=["monad", "ethereum", "both"], default="monad")
    ap.add_argument("--sample", type=int, default=None, help="uniform sample size per proof (default: all)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", required=True)
    ap.add_argument("--layout-out", help="write the full layout (both byte orders) of the first proof here")
    ap.add_argument("--layout-be-out", help="write harness-format big-endian-only layout of the first proof here")
    args = ap.parse_args(argv)

    sys.path.insert(0, os.path.join(os.path.abspath(args.repo), "harness"))
    import evm  # noqa: E402  (the repository's harness, unmodified)

    artifact = json.load(open(args.contract))
    code = artifact["bytecode"]["object"]
    initcode = bytes.fromhex(code[2:] if code.startswith("0x") else code)
    selectors = error_selectors(artifact)

    proofs = []
    for path in args.calldata:
        text = "".join(open(path).read().split())
        proofs.append((path, bytes.fromhex(text[2:] if text.startswith("0x") else text)))

    first_layout = field_layout(proofs[0][1])
    if args.layout_out:
        with open(args.layout_out, "w") as f:
            json.dump(first_layout, f, indent=0)
    if args.layout_be_out:
        with open(args.layout_be_out, "w") as f:
            json.dump([{k: e[k] for k in ("offset", "size", "modulus")}
                       for e in first_layout if e["endian"] == "big"], f, indent=0)

    networks = ["monad", "ethereum"] if args.network == "both" else [args.network]
    report = {"modulus": P, "sample": args.sample, "seed": args.seed, "results": []}
    for network in networks:
        with evm.local_node(network) as node:
            dep = node.deploy(initcode)
            addr = dep["contract_address"]
            for path, data in proofs:
                ok, why = call(node, evm, addr, data)
                if not ok:
                    raise SystemExit(f"{path}: unmodified proof rejected on {network}: {why}")
                layout = field_layout(data)
                noncanon_in_original = [e for e in layout if not e["canonical"]]
                chosen = layout
                if args.sample is not None and args.sample < len(layout):
                    rng = random.Random(args.seed)
                    chosen = sorted(rng.sample(layout, args.sample), key=lambda e: e["offset"])
                per_section: dict = {}
                accepted = []
                t0 = time.time()
                for el in chosen:
                    acc, why = call(node, evm, addr, reencode(data, el))
                    s = per_section.setdefault(el["section"], {
                        "endian": el["endian"],
                        "elements_in_section": sum(1 for e in layout if e["section"] == el["section"]),
                        "tried": 0, "rejected": 0, "reasons": {}})
                    s["tried"] += 1
                    if acc:
                        accepted.append({"offset": el["offset"], "section": el["section"], "endian": el["endian"]})
                    else:
                        s["rejected"] += 1
                        c = classify(why, selectors)
                        s["reasons"][c] = s["reasons"].get(c, 0) + 1
                tried = sum(s["tried"] for s in per_section.values())
                rejected = sum(s["rejected"] for s in per_section.values())
                by_order = {}
                for s in per_section.values():
                    o = by_order.setdefault(s["endian"], {"tried": 0, "rejected": 0})
                    o["tried"] += s["tried"]
                    o["rejected"] += s["rejected"]
                report["results"].append({
                    "network": network,
                    "hardfork": node.info()["hardfork"],
                    "calldata": os.path.basename(path),
                    "field_elements_in_blob": len(layout),
                    "noncanonical_in_original": len(noncanon_in_original),
                    "tried": tried,
                    "rejected": rejected,
                    "by_byte_order": by_order,
                    "accepted": accepted,
                    "seconds": round(time.time() - t0, 1),
                    "sections": per_section,
                })
                print(f"{network} {os.path.basename(path)}: {rejected}/{tried} rejected "
                      f"({len(accepted)} accepted) in {time.time() - t0:.0f}s", file=sys.stderr)
    write_report(args.out, report)
    return 0


def write_report(path: str, report: dict):
    """The report with one result (network and proof) per line."""
    head = json.dumps({k: v for k, v in report.items() if k != "results"})[:-1]
    with open(path, "w") as f:
        f.write(head + ', "results": [\n' + ",\n".join(json.dumps(r) for r in report["results"]) + "\n]}\n")


if __name__ == "__main__":
    raise SystemExit(main())
