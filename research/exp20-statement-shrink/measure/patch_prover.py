import sys
root = sys.argv[1]
p = root + "/src/bin/monad-pq-stark/main.rs"
s = open(p).read()
if "airs_exp20" not in s:
    s = s.replace("mod airs;\n", "mod airs;\nmod airs_exp20;\n", 1)
    s = s.replace("use airs::{BoolAir,", "use airs_exp20::{Poseidon2PathAir, WideAir, poseidon2_path_trace, wide_trace};\nuse airs::{BoolAir,", 1)
    s = s.replace("    air: String,\n    log_height: usize,", "    air: String,\n    width: usize,\n    log_height: usize,", 1)
    s = s.replace('        "bool" => "BoolStarkVerifier",\n        other => panic!',
                  '        "bool" => "BoolStarkVerifier",\n        "wide" => "WideStarkVerifier",\n        "p2path" => "Poseidon2PathStarkVerifier",\n        other => panic!', 1)
    s = s.replace('    Args {\n        log_height: num("--log-height", "6"),',
                  '    Args {\n        width: num("--width", "441"),\n        log_height: num("--log-height", "6"),', 1)
    s = s.replace('        "bool" => run(&args, &BoolAir, "BoolAir", |i| bool_trace(1 + i as u32, n)),\n        _ => unreachable!(),',
                  '        "bool" => run(&args, &BoolAir, "BoolAir", |i| bool_trace(1 + i as u32, n)),\n'
                  '        "wide" => run(&args, &WideAir { width: args.width }, "WideAir", |i| {\n'
                  '            wide_trace(args.width, 1000 + i as u64, n)\n        }),\n'
                  '        "p2path" => run(&args, &Poseidon2PathAir, "Poseidon2PathAir", |i| {\n'
                  '            poseidon2_path_trace(7 + i as u64, n)\n        }),\n        _ => unreachable!(),', 1)
    for needle in ("airs_exp20::", '"wide" => "WideStarkVerifier"', 'width: num("--width"', '"p2path" => run('):
        assert needle in s, needle
    open(p, "w").write(s)
c = open(root + "/Cargo.toml").read()
if "p3-poseidon2" not in c:
    line = 'p3-poseidon2 = { git = "https://github.com/Plonky3/Plonky3", rev = "0d803737b681774186cd283b1fd2d8e493655c82" }\n'
    c = c.replace("p3-symmetric =", line + "p3-symmetric =", 1)
    open(root + "/Cargo.toml", "w").write(c)
print("patched")
