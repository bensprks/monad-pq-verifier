# Experiment 22: LeanZK over STIR

Code and data for `docs/RESEARCH.md` §16: does a non-hiding STIR PCS, with LeanZK supplying zero
knowledge in the STARK, beat FRI on Monad gas and proof size for the withdrawal statements?

Figures are **estimates** unless a table row says it is measured.

## Layout

| Path | What |
|---|---|
| `model/stir_schedule.py` | Port of Plonky3 `p3-stir`'s Johnson-regime schedule (pinned rev `0d803737`): `StirConfig::try_new_with_fold_count`, the `StirSoundness` Johnson impl, `PcsBatch`, and the `p3-security` formulas they call. `s` (OOD samples per round) is a parameter; the pinned code fixes `s = 1`, and `s = 2` is a hypothetical patch. |
| `model/stir_model.py` | Cost model of a LeanZK uni-STARK over `TwoAdicStirPcs`: proof bytes in the `../verifier` layout, Monad gas (input side from experiment 20's fitted `HidingFriVerifier` components; STIR commit phase from operation counts at measured KoalaBear5 op gas), STARK-level ALI/DEEP bits at STIR's initial list size, projected Chromium 4-thread prover time. `python3 -I stir_model.py specs_exp22.json > stir_picks.jsonl`. |
| `model/compare.py` | Markdown table of STIR picks against experiment 20's FRI picks for the same LeanZK statement. |
| `model/exp20/` | Experiment 20's FRI model, fit and picks, copied unchanged from `research/exp20-statement-shrink` (`model.py`, `fit_model.py`, `model.json`, `floor.jsonl`, `variants.jsonl`, `p2ref.jsonl`, `shapes.json`). |
| `qsolve/` | Experiment 20's FRI query solver (p3-security), unchanged. |
