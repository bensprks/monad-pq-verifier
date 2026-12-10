#!/usr/bin/env bash
# Install the current commit into an unrelated Foundry project and verify a Rust API proof
# against the reference withdrawal example.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
proof=$(realpath "${1:?usage: smoke_consumer.sh PROOF_JSON}")
revision=$(git -C "$repo" rev-parse HEAD)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cd "$tmp"
mkdir test fixtures
cp "$repo/examples/rescue24-withdraw/profile.json" fixtures/profile.json
cp "$proof" fixtures/proof.json
cat > foundry.toml <<'TOML'
[profile.default]
solc = "0.8.30"
evm_version = "prague"
network = "monad"
optimizer = true
optimizer_runs = 1_000_000
via_ir = true
bytecode_hash = "none"
fs_permissions = [{ access = "read", path = "./fixtures" }]
remappings = [
  "monad-pq-zk/=lib/monad-pq-zk/src/",
  "monad-pq-zk-examples/=lib/monad-pq-zk/examples/",
]
TOML

git init -q
git -c protocol.file.allow=always clone -q --recurse-submodules "file://$repo" lib/monad-pq-zk
git -C lib/monad-pq-zk checkout -q --detach "$revision"
cat > test/ConsumerSmoke.t.sol <<'SOL'
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IStarkVerifier} from "monad-pq-zk/interfaces/IStarkVerifier.sol";
import {Rescue24PublicInputs} from "monad-pq-zk-examples/rescue24-withdraw/src/Rescue24PublicInputs.sol";
import {Rescue24Withdraw100Verifier} from "monad-pq-zk-examples/rescue24-withdraw/src/Rescue24Withdraw100Verifier.sol";

contract ConsumerSmoke is Test {
    using stdJson for string;

    function test_acceptsRustProof() public {
        IStarkVerifier verifier = new Rescue24Withdraw100Verifier();
        string memory profile = vm.readFile("fixtures/profile.json");
        assertEq(verifier.configHash(), profile.readBytes32(".config_hash"));

        string memory statement = vm.readFile("fixtures/proof.json");
        uint32[] memory inputs = Rescue24PublicInputs.encode(
            statement.readBytes32(".root"),
            statement.readBytes32(".nullifier"),
            statement.readBytes32(".change_note"),
            statement.readUint(".amount"),
            statement.readAddress(".recipient")
        );
        verifier.verify(inputs, statement.readBytes(".proof"));
    }
}
SOL

forge test --deny warnings --match-contract ConsumerSmoke
