#!/usr/bin/env python3
"""Adds `--air rescue24` (Rescue24WithdrawAir, `--rounds-per-row k`) to a copy of `prover/`.

    python3 -I patch_prover.py PROVER_DIR
"""
import os
import shutil
import sys

root = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
bin_dir = os.path.join(root, "src", "bin", "monad-pq-stark")
shutil.copy(os.path.join(here, "airs_exp25.rs"), bin_dir)
shutil.copy(os.path.join(here, "..", "rescue", "rescue24_consts.rs"), bin_dir)

p = os.path.join(bin_dir, "main.rs")
s = open(p).read()
if "airs_exp25" not in s:
    edits = [
        ("mod airs;\n", "mod airs;\nmod airs_exp25;\n"),
        (
            "use airs::{BoolAir,",
            "use airs_exp25::{Rescue24WithdrawAir, rescue24_self_check, rescue24_withdraw_trace};\nuse airs::{BoolAir,",
        ),
        (
            "    air: String,\n    log_height: usize,",
            "    air: String,\n    rounds_per_row: usize,\n    log_height: usize,",
        ),
        (
            '        "bool" => "BoolStarkVerifier",\n        other => panic!',
            '        "bool" => "BoolStarkVerifier",\n        "rescue24" => "Rescue24WithdrawStarkVerifier",\n        other => panic!',
        ),
        (
            '    Args {\n        log_height: num("--log-height", "6"),',
            '    Args {\n        rounds_per_row: num("--rounds-per-row", "1"),\n        log_height: num("--log-height", "9"),',
        ),
        (
            '        "bool" => run(&args, &BoolAir, "BoolAir", |i| bool_trace(1 + i as u32, n)),\n        _ => unreachable!(),',
            '        "bool" => run(&args, &BoolAir, "BoolAir", |i| bool_trace(1 + i as u32, n)),\n'
            '        "rescue24" => {\n'
            '            rescue24_self_check();\n'
            '            let air = Rescue24WithdrawAir::new(args.rounds_per_row, args.log_height);\n'
            '            run(&args, &air, "Rescue24WithdrawAir", |i| rescue24_withdraw_trace(&air, 25 + i as u64))\n'
            '        }\n'
            '        _ => unreachable!(),',
        ),
    ]
    for old, new in edits:
        assert s.count(old) == 1, old
        s = s.replace(old, new, 1)
    open(p, "w").write(s)
print("patched prover: --air rescue24")
