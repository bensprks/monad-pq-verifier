# Experiments

One folder and one pull request per experiment, numbered in the order they were started: `experiments/01-monad-cost-model/`, `experiments/02-field-kernels/`, …

Copy [`_template/`](_template/) to start one.

## What a finished experiment contains

- **`README.md`.** The question, the hypothesis, the method, the results and the verdict, in that order. Start with the verdict in one or two sentences. Say what was not measured.
- **`run.sh` (or equivalent).** It reproduces every number from a clean checkout. Pin every external dependency to a commit, and clone into a scratch directory, not into this repository.
- **`bench.sh`,** if the experiment times anything. It runs every timing measurement from prebuilt artifacts, with no compiling inside it, through `harness/measure_prover.py` or `harness/quiet.py run`. It is run in a timing window (see [docs/metrics.md](../docs/metrics.md#timing-on-a-shared-machine)).
- **`results/`.**
  - The raw output of the harness, from `harness/measure_onchain.py` and `harness/measure_prover.py`.
  - One `*.result.json` record per candidate, workload and profile (see [docs/metrics.md](../docs/metrics.md#result-records)).
  - An experiment that measures no candidate, such as a cost model, keeps only its raw results.
- **Updated [`docs/claims.md`](../docs/claims.md).** Add any external figure the experiment relied on, confirmed or refuted.
- **Updated README table.** Run `python3 harness/compare.py --write`.

## Reviewing an experiment

A reviewer should be able to answer yes to each of these:

- Does `run.sh` reproduce the numbers?
- Is every security figure derived in the README, not asserted?
- Do mutated proofs fail, and does every field element re-encoded as x + p fail?
- Were at least 20 independent proofs measured, and is the gas spread reported?
- Were the timings taken in a timing window, with `quiet: true`?
- Are projections labelled `"status": "projected"` and kept out of qualification?
