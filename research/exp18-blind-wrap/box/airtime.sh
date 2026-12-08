#!/bin/bash
# Relayer-scale register-file Keccak-AIR proving time (HidingFriPcs: an upper bound for a non-ZK
# relayer layer). Timing slot A (cores 8-11), 4 CPUs, 8 GiB, under the shared timing lock.
OUT=/data/exp18-blind-wrap/results/airtime.jsonl
for cfg in "170 1" "170 2" "341 1" "341 2" "682 1"; do
  set -- $cfg
  for run in 1 2 3; do
    flock /data/pq-shared/timing.lock docker run --rm --name exp18-blind-wrap-airtime --cpus 4 --memory 8g \
      -v /data/exp18-blind-wrap:/work docker.io/library/rust:1.96.0-bookworm taskset -c 8-11 \
      /work/exp13stock/research/exp13-keccak-air/prover/target/release/exp13 prove --design register-file \
      --perms $1 --log-blowup $2 --queries 20 --max-log-arity 3 --log-final-poly 2 \
      | tail -1 | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); d['run']=$run; d['perms_arg']=$1; print(json.dumps(d))" >> $OUT 2>>/data/exp18-blind-wrap/logs/airtime.err
  done
done
echo DONE >> /data/exp18-blind-wrap/logs/airtime.err
