#!/bin/bash
# Reproduce the measurements in ../data from a work directory laid out as:
#   base/      checkout of main before the optimization (00809fb), `forge build` done
#   opt/       checkout of the optimized verifier, `forge build` done
#   exporter   prover/ binary (`cargo build --release` in prover/, Plonky3 0d80373)
#   anvil and forge on PATH (Foundry >= 1.9.0, `anvil --network monad`)
# Usage: campaign.sh <workdir> <this scripts dir> <configs dir> <output dir>
set -euo pipefail
W="$1"; S="$2"; C="$3"; O="$4"
EXP="$W/exporter"
mkdir -p "$O"
# Before / after on the README and experiment-12 profiles (20/20/5 and 5 seeds per profile).
python3 -I "$S/gasbench.py" --repo "$W/base" --exporter "$EXP" --configs "$C/profiles.json" --out "$O/before" --fixtures "$W/fixtures" --label before
python3 -I "$S/gasbench.py" --repo "$W/opt" --exporter "$EXP" --configs "$C/profiles.json" --out "$O/final" --fixtures "$W/fixtures" --label final
# Per-section profiles (instrumented copies; checkpoints cost a few gas each).
python3 -I "$S/instrument_before.py" "$W/base" "$W/prof-before" "$S/Prof.sol"
python3 -I "$S/instrument_opt.py" "$W/opt" "$W/prof-opt" "$S/Prof.sol"
(cd "$W/prof-before" && forge build)
(cd "$W/prof-opt" && forge build)
python3 -I "$S/profile.py" --repo "$W/prof-before" --buckets "$S/buckets_before.json" --configs "$C/profiles.json" --fixtures "$W/fixtures" --out "$O/profile_before.jsonl" --label before --seeds 1
python3 -I "$S/profile.py" --repo "$W/prof-opt" --buckets "$S/buckets_opt.json" --configs "$C/profiles.json" --fixtures "$W/fixtures" --out "$O/profile_final.jsonl" --label final
# Model grid (one proof per configuration) and its profile.
python3 -I "$S/gasbench.py" --repo "$W/opt" --exporter "$EXP" --configs "$C/grid.json" --out "$O/grid" --fixtures "$W/gridfx" --seeds 1 --mutations 4 --noncanonical 8 --label grid
python3 -I "$S/gasbench.py" --repo "$W/base" --exporter "$EXP" --configs "$C/grid.json" --out "$O/gridbase" --fixtures "$W/gridfx" --seeds 1 --mutations 4 --noncanonical 8 --label gridbase
python3 -I "$S/profile.py" --repo "$W/prof-opt" --buckets "$S/buckets_opt.json" --configs "$C/grid.json" --fixtures "$W/gridfx" --out "$O/profile_grid.jsonl" --label grid
# Base vs optimized accept/reject agreement on every fixture.
python3 -I "$S/diffcampaign.py" --base "$W/base" --opt "$W/opt" --configs "$C/profiles.json" --fixtures "$W/fixtures" --out "$O/diff.jsonl" --mutations 48
python3 -I "$S/diffcampaign.py" --base "$W/base" --opt "$W/opt" --configs "$C/grid.json" --fixtures "$W/gridfx" --out "$O/diff.jsonl" --mutations 48
# Model and cap-height projection.
python3 -I "$S/fit_model.py" --profile "$O/profile_grid.jsonl" --measured "$O/grid/results.jsonl" --validate "$O/profile_final.jsonl" --out "$O/model.json"
python3 -I "$S/cap_projection.py" --model "$O/model.json" --results "$O/final/results.jsonl" --out "$O/cap_projection.json"
