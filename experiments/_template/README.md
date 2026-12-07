# NN · Title

**Verdict.** One or two sentences: what this shows and what it means for the choice.

## Question

What this experiment answers, and why it matters for the general verifier.

## Hypothesis and stop criteria

What we expect, and what result would end this line of work.

## Method

- Workload(s), candidate(s) and security profile(s).
- Pinned external code, with commits.
- Machine and environments (see `docs/metrics.md`).

## Results

| Candidate | Workload | Profile | Proof | Monad charged gas | Prover (env): median, peak RAM |
|---|---|---|---:|---:|---|

Raw data: `results/`.

## Security

Derive the classical and quantum soundness for each profile, as `docs/security.md` requires.

## Not measured

What a reader might assume this covers but it does not.

## Reproduce

```bash
./run.sh
```
