"""Experiment 20, on top of patch_codegen.py: in memory-spill mode, split `_evalConstraints` into
private functions of SPILL_CHUNK lines (loads and shared nodes, then the fold), so via-IR optimises
small functions. Only when no periodic column is used (their values are locals)."""
import sys

p = sys.argv[1] + "/src/bin/monad-pq-stark/codegen.rs"
s = open(p).read()
assert "SPILL_LIMIT" in s, "apply patch_codegen.py first"
if "SPILL_CHUNK" in s:
    print("already patched")
    sys.exit(0)

s = s.replace("const SPILL_LIMIT: usize = 40;",
              "const SPILL_LIMIT: usize = 40;\n/// Lines per private function in memory-spill mode.\nconst SPILL_CHUNK: usize = 150;", 1)

old_alloc = """        prologue = format!(
            "        uint256 __m;\\n        assembly (\\"memory-safe\\") {{\\n            __m := mload(0x40)\\n            mstore(0x40, add(__m, {}))\\n        }}\\n{prologue}",
            32 * next_slot
        );"""
new_alloc = """        spill_alloc = format!(
            "        uint256 __m;\\n        assembly (\\"memory-safe\\") {{\\n            __m := mload(0x40)\\n            mstore(0x40, add(__m, {}))\\n        }}\\n",
            32 * next_slot
        );"""
assert old_alloc in s, "alloc"
s = s.replace(old_alloc, new_alloc, 1)
s = s.replace("    let mut slot: Vec<Option<usize>> = vec![None; n];",
              "    let mut slot: Vec<Option<usize>> = vec![None; n];\n    let mut spill_alloc = String::new();", 1)

old_body = '    em.body = format!("{prologue}{periodic_code}{shared}");'
new_body = """    let chunked = spill && periodic_code.is_empty() && dag.roots.len() > 1;
    let mut chunk_fns = String::new();
    if chunked {
        let lines: Vec<&str> = prologue.lines().chain(shared.lines()).collect();
        let mut calls = String::new();
        for (k, ch) in lines.chunks(SPILL_CHUNK).enumerate() {
            let _ = writeln!(calls, "        _ec{k}(io, __m);");
            let _ = writeln!(chunk_fns, "\\n    function _ec{k}(ConstraintInputs memory io, uint256 __m) private pure {{");
            for l in ch {
                let _ = writeln!(chunk_fns, "{l}");
            }
            let _ = writeln!(chunk_fns, "    }}");
        }
        let flines: Vec<String> = fold.lines().map(|l| l.to_string()).collect();
        let mut fcalls = String::new();
        for (k, ch) in flines.chunks(SPILL_CHUNK).enumerate() {
            let _ = writeln!(fcalls, "        acc = _fold{k}(io, __m, acc, io.alpha);");
            let _ = writeln!(
                chunk_fns,
                "\\n    function _fold{k}(ConstraintInputs memory io, uint256 __m, EF5 acc, EF5 alpha) private pure returns (EF5) {{"
            );
            for l in ch {
                let _ = writeln!(chunk_fns, "{l}");
            }
            let _ = writeln!(chunk_fns, "        return acc;\\n    }}");
        }
        em.body = format!("{spill_alloc}{calls}");
        fold = fcalls;
    } else {
        em.body = format!("{spill_alloc}{prologue}{periodic_code}{shared}");
    }"""
assert old_body in s, "body"
s = s.replace(old_body, new_body, 1)

old_ab = '    let alpha_bind = if dag.roots.len() > 1 { "        EF5 alpha = io.alpha;\\n" } else { "" };'
new_ab = '    let alpha_bind = if dag.roots.len() > 1 && !chunked { "        EF5 alpha = io.alpha;\\n" } else { "" };'
assert old_ab in s, "alpha_bind"
s = s.replace(old_ab, new_ab, 1)

old_h = '        helpers = if spill { SPILL_HELPERS } else { "" },'
new_h = '        helpers = format!("{}{}", if spill { SPILL_HELPERS } else { "" }, chunk_fns),'
assert old_h in s, "helpers"
s = s.replace(old_h, new_h, 1)
open(p, "w").write(s)
print("patched codegen (chunks)")
