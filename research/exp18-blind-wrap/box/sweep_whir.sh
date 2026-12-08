#!/bin/bash
# Experiment 03 pipeline at relayer parameters; 5 proofs each.
docker run --rm --name exp18-blind-wrap-whir --cpus 4 --memory 24g -v /data/exp18-blind-wrap:/work \
  -e NPROOFS=5 -e SOLC=/work/solc-0.8.28 -e PATH=/work/foundry:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  docker.io/library/rust:1.96.0-bookworm taskset -c 0-7 python3 /work/exp03/experiments/03-whir-baseline/scripts/sweep.py run /work/whirwork \
  k22_lir6_ff4_a2_d32_pow30_p100 k20_lir8_ff4_a2_d32_pow30_p100 k18_lir10_ff4_a2_d32_pow30_p100 k16_lir12_ff4_a2_d32_pow30_p100 k24_lir4_ff4_a2_d32_pow30_p100 \
  k22_lir5_ff4_a2_d32_pow30_p128 k20_lir6_ff4_a2_d32_pow30_p128 k16_lir9_ff4_a2_d32_pow30_p128 k14_lir12_ff4_a2_d32_pow30_p128 \
  > /data/exp18-blind-wrap/logs/sweep_whir.jsonl 2> /data/exp18-blind-wrap/logs/sweep_whir.err
echo EXIT $? >> /data/exp18-blind-wrap/logs/sweep_whir.err
