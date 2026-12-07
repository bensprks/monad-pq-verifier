# Metrics

Every candidate is measured the same way, with the harness in `harness/`, so numbers from different experiments can sit in one table.

## On chain

Measured on a disposable local node: `anvil --network monad --enable-tx-gas-limit` (Foundry 1.9.0, hardfork `MonadTen`). Ethereum (`--hardfork osaka`) is optional and for comparison only. [Experiment 01](../experiments/01-monad-cost-model/) found that it matches the Monad client source on every cost a verifier depends on.

| Metric | Definition |
|---|---|
| Proof bytes | The proof alone, without selector, ABI framing or public inputs |
| Submitted bytes | All calldata of the verification transaction |
| Receipt gas | `gasUsed` from the receipt |
| Charged gas | What the sender pays, in gas: the fee divided by the gas price. Monad charges the gas limit, so this equals the limit submitted. |
| Execution gas | Receipt gas minus 21,000 minus standard calldata gas (4 per zero byte, 16 per nonzero byte). Undefined when the calldata floor binds. |
| Calldata floor | EIP-7623, enforced on Monad: 21,000 + 10 per zero byte + 40 per nonzero byte. A transaction pays the larger of the floor and standard calldata gas plus execution. |
| Gas spread | Maximum minus minimum receipt gas over at least 20 valid proofs for the same circuit, from independent randomness. Variation comes from Merkle multiproof deduplication, rejection sampling and the share of zero bytes in the calldata. Monad charges the limit, so a verifier whose cost varies forces every user to overpay. |
| Runtime bytes | Deployed code size. Monad allows 128 KiB, 131,072 bytes (Ethereum 24 KiB). |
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

**The browser target** (charter decision 6) is a Quantum Pools withdrawal proved in at most 10 s on an M3-class laptop, with 5 s as a stretch goal.
- WASM SIMD and Web Workers are allowed, so multi-threaded Chromium (`wasm-chromium-<threads>t`) is the primary environment.
- The single-threaded time (`wasm-chromium-1t`) is still logged, as the fallback for a page that cannot run threads: WASM threads need a cross-origin-isolated page.

## Security

Defined in [security.md](security.md). Each record carries:

- the proven classical bits, which are the IOP's round-by-round soundness, and the profile,
- the quantum bits and the model behind them,
- any conjectures (there must be none to qualify),
- the assumptions,
- the field and the hash.

## Result records

Each experiment writes one `*.result.json` per candidate, workload and profile under `experiments/<id>/results/`, next to the compact summaries it was built from. Raw per-transaction output goes to `results/raw/`, which is not committed ([what stays out](../experiments/README.md#what-stays-out)). `harness/results.py` validates the records and `harness/compare.py --write` rebuilds the table in the README. [`harness/schema/result.v1.json`](../harness/schema/result.v1.json) describes the format.

A record qualifies only if all of these hold:

- it is a candidate, not a calibration,
- its status is `measured`, not `partial` or `projected`,
- it has at least 100 proven bits,
- it relies on no conjecture,
- it states its quantum soundness,
- it is zero-knowledge,
- it was measured on Monad, and its charged gas is within the 30M transaction cap,
- its runtime size was measured and is at most 131,072 bytes, Monad's 128 KiB code limit,
- `proofs_measured` is at least 20 (charter decision 5),
- the mutation check and the non-canonical check were both run, each with at least one case tried,
- it rejected every mutated proof and every non-canonical field element it was given.

`harness/results.py`'s `qualification()` applies these rules, and the README table gives the reasons a record fails.
