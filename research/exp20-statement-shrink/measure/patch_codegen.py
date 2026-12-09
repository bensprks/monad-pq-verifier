"""Experiment 20: memory-spill mode for large AIRs in monad-pq-stark's Solidity codegen.

Above SPILL_LIMIT named values (opened columns, public values, shared subexpressions), the
generated `_evalConstraints` keeps them in a memory scratch area instead of Solidity locals, which
via-IR cannot lay out on the stack at a few hundred constraints. Small AIRs are unchanged.
"""
import sys

p = sys.argv[1] + "/src/bin/monad-pq-stark/codegen.rs"
s = open(p).read()
if "SPILL_LIMIT" in s:
    print("already patched")
    sys.exit(0)

s = s.replace("const MAX_INLINE_DEPTH: usize = 4;",
              "const MAX_INLINE_DEPTH: usize = 4;\n/// Above this many named values, `_evalConstraints` keeps them in memory (Experiment 20).\nconst SPILL_LIMIT: usize = 40;", 1)

anchor = """    let mut em = Emitter {
        dag,
        kind,"""
spill = """    // Memory-spill mode: named leaves and shared nodes live in a scratch area.
    let named = (0..n)
        .filter(|&i| local[i].is_some() && !matches!(dag.nodes[i], Node::Periodic(_) | Node::IsFirstRow | Node::IsLastRow | Node::IsTransition))
        .count();
    let spill = named > SPILL_LIMIT;
    let mut slot: Vec<Option<usize>> = vec![None; n];
    if spill {
        let mut next_slot = 0usize;
        prologue.clear();
        for i in 0..n {
            if local[i].is_none() || matches!(dag.nodes[i], Node::Periodic(_) | Node::IsFirstRow | Node::IsLastRow | Node::IsTransition) {
                continue;
            }
            let sl = next_slot;
            next_slot += 1;
            slot[i] = Some(sl);
            let ld = if kind[i] == Kind::Base { "_lB" } else { "_lE" };
            match dag.nodes[i] {
                Node::Main { next, col } => {
                    let base = if next { "io.mainNext" } else { "io.mainLocal" };
                    let off = if col == 0 { base.to_string() } else { format!("{base} + {}", 20 * col) };
                    let _ = writeln!(prologue, "        _sE(__m, {sl}, KoalaBear5.readCalldataCanonicalLE({off}));");
                }
                Node::Public(idx) => {
                    let _ = writeln!(prologue, "        _sB(__m, {sl}, io.publicValues[{idx}]);");
                }
                _ => {}
            }
            local[i] = Some(format!("{ld}(__m, {sl})"));
        }
        prologue = format!(
            "        uint256 __m;\\n        assembly (\\"memory-safe\\") {{\\n            __m := mload(0x40)\\n            mstore(0x40, add(__m, {}))\\n        }}\\n{prologue}",
            32 * next_slot
        );
    }

"""
assert anchor in s
s = s.replace(anchor, spill + anchor, 1)

old_shared = """        let ty = if em.kind[i] == Kind::Base { "uint256" } else { "EF5" };
        let rhs = em.expr(i);
        let _ = writeln!(shared, "        {ty} t{i} = {rhs};");"""
new_shared = """        let ty = if em.kind[i] == Kind::Base { "uint256" } else { "EF5" };
        let rhs = em.expr(i);
        if let Some(sl) = slot[i] {
            let st = if em.kind[i] == Kind::Base { "_sB" } else { "_sE" };
            let _ = writeln!(shared, "        {st}(__m, {sl}, {rhs});");
        } else {
            let _ = writeln!(shared, "        {ty} t{i} = {rhs};");
        }"""
assert old_shared in s
s = s.replace(old_shared, new_shared, 1)

old_tail = """{body}{alpha_bind}{fold}    }}
}}
\"#,"""
new_tail = """{body}{alpha_bind}{fold}    }}
{helpers}}}
\"#,"""
assert old_tail in s
s = s.replace(old_tail, new_tail, 1)

old_args = """        alpha_bind = alpha_bind,
        fold = fold,
    )"""
new_args = """        alpha_bind = alpha_bind,
        fold = fold,
        helpers = if spill { SPILL_HELPERS } else { "" },
    )"""
assert old_args in s
s = s.replace(old_args, new_args, 1)

s = s.replace("/// Emits the complete generated verifier contract for one AIR and configuration.",
              """const SPILL_HELPERS: &str = r#"
    function _sE(uint256 m, uint256 s, EF5 v) private pure {
        assembly ("memory-safe") {
            mstore(add(m, shl(5, s)), v)
        }
    }

    function _lE(uint256 m, uint256 s) private pure returns (EF5 v) {
        assembly ("memory-safe") {
            v := mload(add(m, shl(5, s)))
        }
    }

    function _sB(uint256 m, uint256 s, uint256 v) private pure {
        assembly ("memory-safe") {
            mstore(add(m, shl(5, s)), v)
        }
    }

    function _lB(uint256 m, uint256 s) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := mload(add(m, shl(5, s)))
        }
    }
"#;

/// Emits the complete generated verifier contract for one AIR and configuration.""", 1)
open(p, "w").write(s)
print("patched codegen")
