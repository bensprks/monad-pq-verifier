#!/bin/bash
docker run --rm --name exp18-blind-wrap-build03 --cpus 4 --memory 24g -v /data/exp18-blind-wrap:/work -e CARGO_HOME=/work/cargo docker.io/library/rust:1.96.0-bookworm taskset -c 0-7 bash -c "cd /work/exp03/experiments/03-whir-baseline/prover && cargo build --release 2>&1 | tail -5" > /data/exp18-blind-wrap/logs/build03.log 2>&1; echo EXIT $? >> /data/exp18-blind-wrap/logs/build03.log
