#!/bin/bash
# Timed runs (cores 8-11, 4 CPUs, 8 GB), each suite under a machine-wide lock.
# usage: timing.sh native|chromium
set -euo pipefail
W=${EXP20_WORKSPACE:-/data/exp20-statement-shrink}   # mounted at /work in the containers
LOCK=${TIMING_LOCK:-$W/timing.lock}                # one timed run per machine
E=/work/exp15/research/exp15-browser-ram
case "$1" in
  native)
    flock $LOCK docker run --rm --name exp20-statement-shrink-native --cpus 4 --memory 8g \
      -v $W:/work -w $E docker.io/library/rust:1.96.0-bookworm taskset -c 8-11 \
      python3 -I scripts/native.py --exe /work/target-exp15/release/exp15 --jobs /work/work/${JOBS:-jobs.jsonl} \
      --out /work/work/native-timing.jsonl --reps 3 --timeout 900 2>&1 | tee $W/logs/native.log ;;
  chromium)
    cp $W/work/presets.json $W/exp15/research/exp15-browser-ram/web/presets.json
    flock $LOCK docker run --rm --name exp20-statement-shrink-chromium --cpus 4 --memory 8g \
      -v $W:/work -w $E mcr.microsoft.com/playwright:v1.65.2-noble taskset -c 8-11 \
      bash scripts/headless.sh chromium ${SUITE:-exp20} 4 3 /work/work/browser exp20-chromium-4t 5400 2>&1 | tee $W/logs/chromium.log ;;
esac
echo "TIMING-$1-DONE"
