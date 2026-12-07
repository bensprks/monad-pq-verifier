# Experiments

One folder and one pull request per experiment, numbered in the order they were started: `experiments/01-monad-cost-model/`, `experiments/02-field-kernels/`, …

Copy [`_template/`](_template/) to start one.

## What a finished experiment contains

- **`README.md`.** The question, the hypothesis, the method, the results and the verdict, in that order. Start with the verdict in one or two sentences. Say what was not measured.
- **`run.sh` (or equivalent).** It reproduces every number from a clean checkout. Pin every external dependency to a commit, and clone into a scratch directory, not into this repository.
- **`results/`.** What a reader needs to check the README, not every transaction.
  - One `*.result.json` record per candidate, workload and profile (see [docs/metrics.md](../docs/metrics.md#result-records)).
  - Compact summaries: one aggregate per operation or kernel, with its gas spread, residual against the model, non-canonical elements tried and rejected, the number of transactions behind it, and the provenance.
  - Every file the README's tables are generated from. An experiment that measures no candidate, such as a cost model, has no records and commits only these.
  - Raw per-transaction output, such as `harness/measure_onchain.py` reports, goes to `results/raw/`. Git ignores that folder and `run.sh` regenerates it. Gas is deterministic for given calldata, so a re-run on the same inputs reproduces it exactly. Prover timings do not reproduce exactly, so keep the `harness/measure_prover.py` reports, which are small, in `results/`.
  - A JSON file with more than a few hundred values holds one record per line or row, not one number per line.
  - CI fails if any tracked file under `results/` is larger than 250 KB.
- **Updated [`docs/claims.md`](../docs/claims.md).** Add any external figure the experiment relied on, confirmed or refuted.
- **Updated README table.** Run `python3 harness/compare.py --write`.

## Reviewing an experiment

A reviewer should be able to answer yes to each of these:

- Does `run.sh` reproduce the numbers?
- Is every security figure derived in the README, not asserted?
- Do mutated proofs fail, and does every field element re-encoded as x + p fail?
- Were at least 20 independent proofs measured, and is the gas spread reported?
- Are projections labelled `"status": "projected"` and kept out of qualification?
