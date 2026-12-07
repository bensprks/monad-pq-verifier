//! narrow-fri queries < requests.jsonl > answers.jsonl
//!     One `stark::QueryRequest` per input line; one answer per output line.
//!
//! narrow-fri prove --log-height H --width W [--preprocessed P] --degree D
//!     --constraints K --ext 4|5|8 --log-blowup B --queries Q --pow P
//!     [--side-pow S] [--commit-pow C] [--arity A] [--final-log L] [--cap C] [--proofs N]
//!     Proves the proxy AIR N times, verifies each proof, prints one JSON object.
//!
//! narrow-fri evals --log-height H --width W [--preprocessed P] --degree D
//!     --constraints K --profile 100|128 --log-blowup B [--proofs N]
//!     The same with multi-stark (WHIR, KoalaBear⁸, not zero-knowledge), counting
//!     the column evaluations each proof carries.

use std::io::{BufRead, Write};

use exp10_narrow_fri::multi;
use exp10_narrow_fri::proxy::Shape;
use exp10_narrow_fri::stark::{prove_and_count, Fri, QueryRequest};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |name: &str| args.iter().position(|a| a == name).map(|i| args[i + 1].clone());
    let num = |name: &str, default: Option<usize>| -> usize {
        get(name).map(|v| v.parse().expect(name)).or(default).unwrap_or_else(|| panic!("{name} is required"))
    };
    let shape = || Shape {
        log_height: num("--log-height", None),
        width: num("--width", None),
        preprocessed_width: num("--preprocessed", Some(0)),
        degree: num("--degree", None),
        constraints: num("--constraints", None),
    };
    match args.get(1).map(String::as_str) {
        Some("queries") => {
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            for line in std::io::stdin().lock().lines() {
                let line = line.expect("stdin");
                if line.trim().is_empty() {
                    continue;
                }
                let req: QueryRequest = serde_json::from_str(&line).expect("a QueryRequest");
                writeln!(out, "{}", req.solve()).expect("stdout");
            }
        }
        Some("prove") => {
            let shape = shape();
            let fri = Fri {
                log_blowup: num("--log-blowup", None),
                num_queries: num("--queries", None),
                pow_bits: num("--pow", None),
                side_pow_bits: num("--side-pow", Some(num("--pow", None))),
                commit_pow_bits: num("--commit-pow", Some(0)),
                max_log_arity: num("--arity", Some(3)),
                log_final_poly_len: num("--final-log", Some(0)),
                cap_height: num("--cap", Some(0)),
            };
            let out = prove_and_count(&shape, num("--ext", None), &fri, num("--proofs", Some(1)));
            println!("{out}");
        }
        Some("evals") => {
            let out = multi::evals(&shape(), num("--profile", None), num("--log-blowup", None), num("--proofs", Some(1)));
            println!("{out}");
        }
        _ => {
            eprintln!("usage: narrow-fri queries < requests.jsonl | narrow-fri prove|evals --log-height H ...");
            std::process::exit(2);
        }
    }
}
