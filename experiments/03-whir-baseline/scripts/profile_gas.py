#!/usr/bin/env python3
"""Where the verifier's gas goes.

Rebuilds one configuration's verifier with a gas log at every section marker (gen_verifier.py with
PROFILE_LOG=1), runs one proof through debug_traceCall on local Monad, and prints the gas spent in
each section. The logs cost a little gas of their own, so totals come from the sweep, not from here.

  profile_gas.py CONFIG_DIR [proof_NNN.hex]

CONFIG_DIR is a directory made by `sweep.py run`: config.json, seeds.json and the proofs' calldata.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "harness"))

import evm  # noqa: E402

# gen_verifier.py logs the remaining gas after each step of the query loop (fixed ids) and at the
# start of each section of the verifier body (ids 1, 2, ..., labelled by the section's comment).
QUERY_MARKERS = {0x1000: "query indices drawn and sorted", 0x1001: "rows checked, hashed and folded", 0x1002: "Merkle paths checked"}
MARKER = re.compile(r"log2\(0, 0, gas\(\), (0x[0-9a-f]+|\d+)\)\s*(.*)")


def build(config_dir: str, out_dir: str) -> tuple[bytes, dict[int, str]]:
    """The instrumented verifier's initcode, and each marker id's label (the Yul comment after it)."""
    for f in ("config.json", "seeds.json"):
        shutil.copy(os.path.join(config_dir, f), out_dir)
    subprocess.run([sys.executable, os.path.join(HERE, "gen_verifier.py"), out_dir, "--build"],
                   env=dict(os.environ, PROFILE_LOG="1"), check=True, capture_output=True)
    labels = dict(QUERY_MARKERS)
    with open(os.path.join(out_dir, "verifier.yul")) as f:
        for line in f:
            m = MARKER.search(line)
            if m and int(m.group(1), 0) < 0x1000:
                labels[int(m.group(1), 0)] = "start: " + (m.group(2).replace("// ----", "").strip() or "end")
    with open(os.path.join(out_dir, "verifier.initcode.hex")) as f:
        return bytes.fromhex(f.read().strip()), labels


def main(argv: list[str]) -> None:
    if len(argv) < 2:
        raise SystemExit(__doc__)
    config_dir = argv[1]
    with open(os.path.join(config_dir, argv[2] if len(argv) > 2 else "proof_000.hex")) as f:
        calldata = bytes.fromhex(f.read().strip())
    with tempfile.TemporaryDirectory() as tmp:
        initcode, labels = build(config_dir, tmp)
    with evm.local_node("monad") as node:
        addr = node.deploy(initcode)["contract_address"]
        trace = node.rpc("debug_traceCall",
                         {"from": node.sender, "to": addr, "data": "0x" + calldata.hex(), "gas": hex(29_000_000)},
                         "latest", {"tracer": "callTracer", "tracerConfig": {"withLog": True}})
    print(f"gas used {int(trace['gasUsed'], 16):,}" + (f", error {trace['error']}" if trace.get("error") else ""))
    print(f"{'gas':>10}  from marker -> to marker")
    previous = None
    for log in trace.get("logs", []):
        gas_left, marker = int(log["topics"][0], 16), int(log["topics"][1], 16)
        if previous is not None:
            print(f"{previous[0] - gas_left:>10,}  {labels.get(previous[1], hex(previous[1]))} -> {labels.get(marker, hex(marker))}")
        previous = (gas_left, marker)


if __name__ == "__main__":
    main(sys.argv)
