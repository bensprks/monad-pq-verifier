//! Exports target-sum XMSS key pairs and signatures (`monad_pq_prover::target_sum_xmss`) as JSON
//! for `scripts/bench_sig.py`.
//!
//! `monad-pq-sig --sweep 10` emits the `w = 4, 8, 16, 32` sweep at height 10, `--production`
//! every named set (`W16_H10`, `W16_H14`, `W16_V40_H*`, `W16_V32_H*`); otherwise
//! `--chunk-bits B --chains V --target T --height H` selects one parameter set. `--leaves`
//! (comma-separated, default first, middle and last leaf) and `--seed` (default 1) pick the
//! signed leaves and the master secret `keccak256("master" || seed)`.

use std::env;

use monad_pq_prover::hex_bytes;
use monad_pq_prover::target_sum_xmss::{Params, SecretKey, test_master, test_message, verify};
use serde_json::{Value, json};

fn export(p: Params, leaves: &[u32], seed: u64) -> Value {
    let (pk, sk) = SecretKey::generate(p, &test_master(seed));
    let signatures: Vec<Value> = leaves
        .iter()
        .map(|&ep| {
            let msg = test_message(ep);
            let s = sk.sign(ep, &msg).expect("no codeword within MAX_ATTEMPTS");
            assert!(verify(&p, &pk, ep.into(), &msg, &s.bytes));
            json!({
                "leaf_index": ep,
                "message": hex_bytes(&msg),
                "counter": s.counter,
                "rho_next_counter": hex_bytes(&sk.rho(ep, s.counter + 1, &msg)),
                "signature": hex_bytes(&s.bytes),
            })
        })
        .collect();
    json!({
        "w": p.w(),
        "chunk_bits": p.chunk_bits,
        "chains": p.chains,
        "target": p.target,
        "height": p.height,
        "signature_bytes": p.signature_len(),
        "verifier_chain_steps": p.verifier_chain_steps(),
        "target_probability": p.target_probability(),
        "public_key": {"seed": hex_bytes(&pk.seed), "root": hex_bytes(&pk.root)},
        "signatures": signatures,
    })
}

fn main() {
    let argv: Vec<String> = env::args().skip(1).collect();
    let get = |flag: &str| argv.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
    let num = |flag: &str, default: u32| -> u32 {
        get(flag).map_or(default, |v| {
            v.parse()
                .unwrap_or_else(|_| panic!("{flag} expects an integer"))
        })
    };
    let seed = get("--seed").map_or(1, |v| v.parse().expect("--seed expects an integer"));
    let leaves_for = |p: &Params| -> Vec<u32> {
        let last = (1u32 << p.height) - 1;
        get("--leaves").map_or(vec![0, last / 2 + 1, last], |v| {
            v.split(',')
                .map(|x| x.parse().expect("--leaves expects integers"))
                .collect()
        })
    };
    let out = if argv.iter().any(|a| a == "--production") {
        let sets = Params::NAMED;
        Value::Array(
            sets.iter()
                .map(|p| export(*p, &leaves_for(p), seed))
                .collect(),
        )
    } else if let Some(h) = get("--sweep") {
        let sets = Params::sweep(h.parse().expect("--sweep expects a height"));
        Value::Array(
            sets.iter()
                .map(|p| export(*p, &leaves_for(p), seed))
                .collect(),
        )
    } else {
        let p = Params::new(
            num("--chunk-bits", 4),
            num("--chains", 64),
            num("--target", 512),
            num("--height", 10),
        );
        export(p, &leaves_for(&p), seed)
    };
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
