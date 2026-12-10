//! Exports target-sum XMSS key pairs and signatures (`monad_pq_prover::target_sum_xmss`) as JSON
//! for `scripts/bench_sig.py`.
//!
//! `monad-pq-sig --sweep 10` emits the `w = 4, 8, 16, 32` sweep at height 10, `--production`
//! every named set (`W16_H10`, `W16_H14`, `W16_V40_H*`, `W16_V32_H*`); otherwise
//! `--chunk-bits B --chains V --target T --height H` selects one parameter set. `--leaves`
//! (comma-separated, default first, middle and last leaf) and `--seed` (default 1) pick the
//! signed leaves and the master secret `keccak256("master" || seed)`. `--set NAME` selects a
//! named set (`W16_V32_H14`, ...). `--message 0x<32 bytes>` signs that message at every leaf
//! instead of the default `keccak256("message" || leaf)`, e.g. for end-to-end tests that need a
//! deterministic key signing a given hash.
//!
//! Each export carries the `IHashSigVerifier` form too: `public_key.commitment`
//! (`keccak256(seed || root)`) and each signature's `encoded_signature`
//! (`seed || root || leafIndex || signature`).

use std::env;

use monad_pq_prover::hex_bytes;
use monad_pq_prover::target_sum_xmss::{
    Hash, Params, SecretKey, encode_signature, test_master, test_message, verify, verify_encoded,
};
use serde_json::{Value, json};

fn parse_hash(hex: &str) -> Hash {
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    assert!(hex.len() == 64, "--message expects 32 bytes of hex");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("--message expects hex");
    }
    out
}

fn export(p: Params, leaves: &[u32], seed: u64, message: Option<Hash>) -> Value {
    let (pk, sk) = SecretKey::generate(p, &test_master(seed));
    let key = pk.commitment();
    let signatures: Vec<Value> = leaves
        .iter()
        .map(|&ep| {
            let msg = message.unwrap_or_else(|| test_message(ep));
            let s = sk.sign(ep, &msg).expect("no codeword within MAX_ATTEMPTS");
            assert!(verify(&p, &pk, ep.into(), &msg, &s.bytes));
            let encoded = encode_signature(&pk, ep, &s.bytes);
            assert_eq!(verify_encoded(&p, &key, &msg, &encoded), Some(ep.into()));
            json!({
                "leaf_index": ep,
                "message": hex_bytes(&msg),
                "counter": s.counter,
                "rho_next_counter": hex_bytes(&sk.rho(ep, s.counter + 1, &msg)),
                "signature": hex_bytes(&s.bytes),
                "encoded_signature": hex_bytes(&encoded),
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
        "public_key": {
            "seed": hex_bytes(&pk.seed),
            "root": hex_bytes(&pk.root),
            "commitment": hex_bytes(&key),
        },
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
    let message = get("--message").map(|m| parse_hash(&m));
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
                .map(|p| export(*p, &leaves_for(p), seed, message))
                .collect(),
        )
    } else if let Some(h) = get("--sweep") {
        let sets = Params::sweep(h.parse().expect("--sweep expects a height"));
        Value::Array(
            sets.iter()
                .map(|p| export(*p, &leaves_for(p), seed, message))
                .collect(),
        )
    } else if let Some(name) = get("--set") {
        let p = Params::by_name(&name)
            .unwrap_or_else(|| panic!("--set expects one of {:?}", Params::NAMES));
        export(p, &leaves_for(&p), seed, message)
    } else {
        let p = Params::new(
            num("--chunk-bits", 4),
            num("--chains", 64),
            num("--target", 512),
            num("--height", 10),
        );
        export(p, &leaves_for(&p), seed, message)
    };
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
