#!/usr/bin/env python3
"""Probe encodings outside the field elements: the 32-byte commitment argument and ABI padding.

Usage: encoding_probe.py --repo <monad-pq-verifier checkout> --contract <artifact> --calldata <hex> --out <json>

Checks on local Monad (harness/evm.py, unmodified):
- each of the 32 commitment bytes XOR 0x01 (the verifier masks digests to 20 bytes;
  the low 12 bytes of the argument must still be bound);
- nonzero bytes in the ABI zero padding after the blob;
- extra bytes appended after the ABI-encoded arguments.
"""

import argparse
import json
import os
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--contract", required=True)
    ap.add_argument("--calldata", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    sys.path.insert(0, os.path.join(os.path.abspath(args.repo), "harness"))
    import evm  # noqa: E402

    code = json.load(open(args.contract))["bytecode"]["object"]
    initcode = bytes.fromhex(code[2:] if code.startswith("0x") else code)
    text = "".join(open(args.calldata).read().split())
    data = bytes.fromhex(text[2:] if text.startswith("0x") else text)
    blob_len = int.from_bytes(data[68:100], "big")
    pad_start, pad_end = 100 + blob_len, len(data)

    def flip(i):
        b = bytearray(data)
        b[i] ^= 0x01
        return bytes(b)

    out = {"calldata": os.path.basename(args.calldata), "padding_bytes": pad_end - pad_start}
    with evm.local_node("monad") as node:
        addr = node.deploy(initcode)["contract_address"]
        assert node.call_ok(addr, data)
        commit = [not node.call_ok(addr, flip(4 + i)) for i in range(32)]
        out["commitment_bytes_0_19_rejected"] = f"{sum(commit[:20])}/20"
        out["commitment_bytes_20_31_rejected"] = f"{sum(commit[20:])}/12"
        pad = [node.call_ok(addr, flip(i)) for i in range(pad_start, pad_end)]
        out["nonzero_padding_accepted"] = f"{sum(pad)}/{len(pad)}"
        out["trailing_32_bytes_accepted"] = node.call_ok(addr, data + bytes([0xAB]) * 32)
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
        f.write("\n")
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
