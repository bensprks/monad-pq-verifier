"""Adds `--air p2pathl0` (Poseidon2PathL0Air) to a prover copy already patched by patch_prover.py."""
import sys
root = sys.argv[1]
p = root + "/src/bin/monad-pq-stark/main.rs"
s = open(p).read()
if "p2pathl0" not in s:
    s = s.replace("use airs_exp20::{Poseidon2PathAir, WideAir, poseidon2_path_trace, wide_trace};",
                  "use airs_exp20::{\n    Poseidon2PathAir, Poseidon2PathL0Air, WideAir, poseidon2_path_l0_trace, poseidon2_path_trace,\n    wide_trace,\n};", 1)
    s = s.replace('        "p2path" => "Poseidon2PathStarkVerifier",\n',
                  '        "p2path" => "Poseidon2PathStarkVerifier",\n        "p2pathl0" => "Poseidon2PathL0StarkVerifier",\n', 1)
    s = s.replace('        "p2path" => run(&args, &Poseidon2PathAir, "Poseidon2PathAir", |i| {\n            poseidon2_path_trace(7 + i as u64, n)\n        }),\n',
                  '        "p2path" => run(&args, &Poseidon2PathAir, "Poseidon2PathAir", |i| {\n            poseidon2_path_trace(7 + i as u64, n)\n        }),\n'
                  '        "p2pathl0" => run(&args, &Poseidon2PathL0Air, "Poseidon2PathL0Air", |i| {\n            poseidon2_path_l0_trace(7 + i as u64, n)\n        }),\n', 1)
    for needle in ("Poseidon2PathL0Air, WideAir", '"p2pathl0" => "Poseidon2PathL0StarkVerifier"', '"p2pathl0" => run('):
        assert needle in s, needle
    open(p, "w").write(s)
print("patched l0")
