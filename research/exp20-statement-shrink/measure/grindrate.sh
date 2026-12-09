#!/bin/bash
# Native Keccak-256 grinding rate on the timing cores (cores 8-11, 4 CPUs), under a machine-wide lock.
set -euo pipefail
W=${EXP20_WORKSPACE:-/data/exp20-statement-shrink}   # mounted at /work in the container
LOCK=${TIMING_LOCK:-$W/timing.lock}
E=/work/exp15/research/exp15-browser-ram
flock $LOCK docker run --rm --name exp20-statement-shrink-grind --cpus 4 --memory 8g \
  -v $W:/work -w $E -e RAYON_NUM_THREADS=4 docker.io/library/rust:1.96.0-bookworm taskset -c 8-11 \
  bash -c 'for b in 20 24; do /work/target-exp15/release/exp15 grind "{\"bits\":$b,\"trials\":32,\"seed\":20}"; done' \
  > $W/work/grindrate.jsonl 2> $W/logs/grindrate.log
echo GRINDRATE-DONE
