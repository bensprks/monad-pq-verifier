#!/bin/bash
# Chromium timing (cores 8-11, 4 CPUs, 8 GB) under the box-wide timing lock.
set -euo pipefail
W=/data/exp23-encouraged-hashes
E=/work/exp15/research/exp15-browser-ram
cp $W/work/presets23.json $W/exp15/research/exp15-browser-ram/web/presets.json
flock /data/pq-shared/timing.lock docker run --rm --name exp23-encouraged-hashes-chromium --cpus 4 --memory 8g \
  -v $W:/work -w $E mcr.microsoft.com/playwright:v1.65.2-noble taskset -c 8-11 \
  bash scripts/headless.sh chromium exp23 4 3 /work/work/browser exp23-chromium-4t 5400 2>&1 | tee $W/logs/chromium.log
echo TIMING-DONE
