# Metrics

Every candidate is measured the same way, with the harness in `harness/`, so numbers from different experiments can sit in one table.

## On chain

Measured on a disposable local node: `anvil --network monad --enable-tx-gas-limit` (Foundry 1.9.0, hardfork `MonadTen`). Ethereum (`--hardfork osaka`) is optional and for comparison only. Experiment 01 checks where anvil's Monad mode departs from the Monad client.

| Metric | Definition |
|---|---|
| Proof bytes | The proof alone, without selector, ABI framing or public inputs |
| Submitted bytes | All calldata of the verification transaction |
| Receipt gas | `gasUsed` from the receipt |
| Charged gas | What the sender pays, in gas: the fee divided by the gas price. Monad charges the gas limit, so this equals the limit submitted. |
| Execution gas | Receipt gas minus 21,000 minus standard calldata gas (4 per zero byte, 16 per nonzero byte). Undefined when the calldata floor binds. |
| Calldata floor | EIP-7623, enforced on Monad: 21,000 + 10 per zero byte + 40 per nonzero byte. A transaction pays the larger of the floor and standard calldata gas plus execution. |
| Gas spread | Maximum minus minimum receipt gas over at least 20 valid proofs for the same circuit, from independent randomness. Variation comes from Merkle multiproof deduplication, rejection sampling and the share of zero bytes in the calldata. Monad charges the limit, so a verifier whose cost varies forces every user to overpay. |
| Runtime bytes | Deployed code size. Monad allows 128 KB (Ethereum 24 KB). |
| Deployment gas | Gas to deploy the verifier, once per application version |
| Mutation check | Number of random one-byte changes to the calldata that the verifier rejects. This is a smoke test, not a soundness argument. |
| Non-canonical check | Number of field elements, re-encoded as x + p, that the verifier rejects. Every one must be rejected (see [security.md](security.md)). |

**The harness submits the exact `eth_estimateGas` result as the gas limit**, with no headroom, and records it as charged gas. That is the best case a careful wallet achieves, and it is only safe for a deterministic verifier. A result record's charged gas is the maximum over its proofs, and its gas spread shows how much headroom a wallet would need when it cannot simulate first.

**What the floor means for design.** The floor and execution do not add up; the transaction pays whichever is larger. A proof of 100 KiB of nonzero bytes pays a 4.12M-gas floor on Monad (measured by `harness/selftest.py`). Its standard calldata gas is 1.66M, so the first ~2.46M gas of verifier execution costs nothing extra. Below that point, cutting execution gas saves nothing; cutting bytes does.

## On the client

| Metric | Definition |
|---|---|
| Proving time | Wall time from witness to serialized proof, median and p95 over at least five runs after one warm-up. State whether witness generation is included. |
| Peak RAM | Native: the process's maximum resident set size (`/usr/bin/time`). WASM: the high-water mark of the module's linear memory plus any workers. |
| Cold download | Bytes a first-time client must fetch before proving: WASM, proving parameters, circuit. Report raw and gzip sizes. |
| Grinding time | Time spent on proof-of-work grinding, reported separately and per environment. It can dominate in single-threaded WASM. |

Every prover measurement carries an environment label:

- `native-<threads>t`: a native binary with that many threads.
- `wasm-node-<threads>t`: WASM run under Node.
- `wasm-chromium-<threads>t`: WASM run in Chromium.

The reference machine is an Apple M3 Max (16 cores, 48 GB). Phones are not measured yet.

### Timing on a shared machine

Several experiments share one laptop, and a build in one worktree slows a timing run in another. So timings are taken in two phases:

1. **While an experiment is being built,** it measures only what load does not change: gas, sizes, counts and peak memory. Any timing it takes is a smoke test, labelled provisional, and no stop rule is applied on it unless it misses by more than 5×.
2. **In a timing window,** each experiment runs its `bench.sh`: every timing measurement, from prebuilt artifacts, with no compiling inside it. Experiments take turns, and nothing else heavy runs.

The harness enforces this. `measure_prover.py`, and `quiet.py run` for timings it cannot take itself (such as a proof timed inside a browser page):

- **Holds a machine-wide lock,** so two timing runs never overlap, even from different worktrees. `python3 harness/quiet.py status` shows who holds it.
- **Waits for a quiet machine** before each repetition: at most 1 core of other work by default (`--max-background-cores`). An idle laptop with a browser and chat open sits around half a core.
- **Records the load for each repetition:** the cores its own command used, and the cores other work kept busy. Both come from the kernel's system-wide CPU counters, minus the command's own CPU time.
- **Discards and re-runs** a repetition taken beside more than the limit. It refuses to time at all if the machine never gets quiet, unless `--allow-busy` is given (smoke tests only).

A result record carries `quiet` and `background_cores_max` in each prover entry. The table marks a timing with `quiet: false` as "(busy machine)". Work that a command starts and does not wait for, such as a browser it leaves running, counts as background.

## Security

Defined in [security.md](security.md). Each record carries:

- the proven classical bits and the profile,
- the quantum bits and the model behind them,
- any conjectures (there must be none to qualify),
- the assumptions,
- the field and the hash.

## Result records

Each experiment writes one `*.result.json` per candidate, workload and profile under `experiments/<id>/results/`, plus the raw harness output it was built from. `harness/results.py` validates the records and `harness/compare.py --write` rebuilds the table in the README. [`harness/schema/result.v1.json`](../harness/schema/result.v1.json) describes the format.

A record qualifies only if all of these hold:

- it is a candidate, not a calibration,
- it was measured, not projected,
- it has at least 100 proven bits,
- it relies on no conjecture,
- it states its quantum soundness,
- it is zero-knowledge,
- it was measured on Monad, under the 30M transaction cap,
- it rejected every mutated proof and every non-canonical field element it was given.
