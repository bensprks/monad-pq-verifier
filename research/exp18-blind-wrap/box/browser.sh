#!/bin/bash
# Headless Chromium, exp18 suite, 4 then 1 threads, 3 reps; timing slot 12-15 under the shared lock.
W=/data/exp18-blind-wrap
mkdir -p $W/results/browser
for t in 4 1; do
  flock /data/pq-shared/timing.lock docker run --rm --name exp18-blind-wrap-browser --cpus 4 --memory 8g \
    -v $W:/work mcr.microsoft.com/playwright:v1.65.2-noble \
    taskset -c 12-15 bash /work/exp15/research/exp15-browser-ram/scripts/headless.sh chromium exp18 $t 3 \
    /work/results/browser "headless Chromium, 4 cores, $t threads" 7200
  echo "EXIT threads=$t $?"
done
echo DONE
