#!/usr/bin/env python3
"""Deploy a verifier on local Monad (and optionally Ethereum) and measure one proof.

Examples:
  python3 harness/measure_onchain.py \
      --contract out/Verifier.sol/Verifier.json --calldata proof.hex \
      --network monad --mutations 32 --out results/onchain.json

  python3 harness/measure_onchain.py --runtime-hex 00 --calldata-random 10240

  # 20 proofs of the same circuit: reports the gas spread a wallet must cover,
  # and checks every field element listed in layout.json for a range check.
  python3 harness/measure_onchain.py --contract out/V.sol/V.json \
      --calldata-dir proofs/ --field-layout proofs/layout.json --mutations 32

--contract takes a Forge artifact (.json) or a file of initcode hex.
--calldata takes a file of hex (with or without 0x); whitespace is ignored.
  Repeat it, or use --calldata-dir (every *.hex file, sorted), to measure
  several proofs. Mutation checks run against the first.
--field-layout takes JSON: a list of {"offset", "size", "modulus"} giving the
  byte position, width and modulus of field elements in the first proof's
  calldata. Each is replaced by x + modulus; a sound verifier rejects all.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import evm  # noqa: E402
from provenance import provenance  # noqa: E402


def read_hex(path: str) -> bytes:
    with open(path) as f:
        text = "".join(f.read().split())
    return bytes.fromhex(text[2:] if text.startswith("0x") else text)


def read_initcode(path: str) -> bytes:
    if path.endswith(".json"):
        with open(path) as f:
            artifact = json.load(f)
        code = artifact["bytecode"]["object"]
        if "__$" in code:
            raise SystemExit(f"{path} has unlinked libraries; link them before measuring")
        return bytes.fromhex(code[2:] if code.startswith("0x") else code)
    return read_hex(path)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--contract", help="Forge artifact JSON or initcode hex file")
    src.add_argument("--runtime-hex", help="raw runtime bytecode as hex; deployed verbatim")
    data = p.add_mutually_exclusive_group(required=True)
    data.add_argument("--calldata", action="append", help="file of calldata hex (repeatable)")
    data.add_argument("--calldata-dir", help="directory of *.hex calldata files, one proof each")
    data.add_argument("--calldata-random", type=int, metavar="N", help="N random nonzero bytes (harness checks)")
    p.add_argument("--network", choices=[*evm.NETWORKS, "both"], default="monad")
    p.add_argument("--headroom-pct", type=float, default=0.0,
                   help="gas limit above the estimate, in percent (Monad charges the limit)")
    p.add_argument("--mutations", type=int, default=0,
                   help="also check that this many one-byte changes to the calldata are rejected")
    p.add_argument("--field-layout", help="JSON list of field-element positions in the first proof")
    p.add_argument("--noncanonical-limit", type=int, default=None,
                   help="check at most this many field elements from --field-layout")
    p.add_argument("--no-expect-success", action="store_true",
                   help="do not require the unmodified calldata to succeed in an eth_call first")
    p.add_argument("--out", help="write JSON here instead of stdout")
    args = p.parse_args(argv)

    initcode = read_initcode(args.contract) if args.contract else evm.runtime_to_initcode(bytes.fromhex(args.runtime_hex))
    if args.calldata:
        calldata = [read_hex(path) for path in args.calldata]
    elif args.calldata_dir:
        paths = sorted(glob.glob(os.path.join(args.calldata_dir, "*.hex")))
        if not paths:
            raise SystemExit(f"no *.hex files in {args.calldata_dir}")
        calldata = [read_hex(path) for path in paths]
    else:
        rng = random.Random(0)
        calldata = bytes(rng.randrange(1, 256) for _ in range(args.calldata_random))

    layout = None
    if args.field_layout:
        with open(args.field_layout) as f:
            layout = json.load(f)

    networks = list(evm.NETWORKS) if args.network == "both" else [args.network]
    report = {
        "provenance": provenance(),
        "results": [
            evm.measure(n, initcode, calldata, headroom_pct=args.headroom_pct,
                        mutation_count=args.mutations, field_layout=layout,
                        noncanonical_limit=args.noncanonical_limit,
                        expect_success=not args.no_expect_success)
            for n in networks
        ],
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
