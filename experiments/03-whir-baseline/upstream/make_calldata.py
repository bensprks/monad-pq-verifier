#!/usr/bin/env python3
"""Build verify(bytes32,bytes) calldata for the sol-whir-p3 KoalaBear-quintic native verifier.

Usage: make_calldata.py OUT_HEX BLOB PROOF_ABI

The expected commitment is the first word of the ABI-encoded WhirProof
(`proof.initialCommitment`, the same value upstream's benchmark script passes).
It is cross-checked against the 20-byte initial commitment stored in the blob
at offset 478 (header 18 + statement point 440 + statement evaluation 20).
Prints a JSON line describing the result.
"""

import hashlib
import json
import sys

SELECTOR = bytes.fromhex("258ae582")  # verify(bytes32,bytes)
COMMITMENT_OFFSET_IN_BLOB = 478


def main() -> None:
    out_hex, blob_path, proof_abi_path = sys.argv[1:4]
    blob = open(blob_path, "rb").read()
    proof_abi = open(proof_abi_path, "rb").read()
    # abi.encode(WhirProof) starts with the tuple offset (0x20), then initialCommitment.
    assert int.from_bytes(proof_abi[0:32], "big") == 0x20, "unexpected proof ABI head"
    commitment = proof_abi[32:64]
    in_blob = blob[COMMITMENT_OFFSET_IN_BLOB:COMMITMENT_OFFSET_IN_BLOB + 20]
    assert commitment == in_blob + bytes(12), "commitment in proof ABI and blob differ"
    padded = blob + bytes(-len(blob) % 32)
    calldata = (
        SELECTOR
        + commitment
        + (0x40).to_bytes(32, "big")
        + len(blob).to_bytes(32, "big")
        + padded
    )
    with open(out_hex, "w") as f:
        f.write("0x" + calldata.hex() + "\n")
    print(json.dumps({
        "out": out_hex,
        "blob": blob_path,
        "blob_bytes": len(blob),
        "blob_sha256": hashlib.sha256(blob).hexdigest(),
        "sibling_order": {0: "breadth-first", 1: "depth-first"}[blob[4]],
        "commitment": "0x" + commitment.hex(),
        "calldata_bytes": len(calldata),
        "calldata_sha256": hashlib.sha256(calldata).hexdigest(),
        "blob_offset_in_calldata": 4 + 32 * 3,
    }))


if __name__ == "__main__":
    main()
