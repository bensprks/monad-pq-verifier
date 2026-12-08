//! lean-fri queries < requests.jsonl > answers.jsonl
//!     One `stark::QueryRequest` per input line; one answer per output line.
//!
//! lean-fri prove --log-height H --width W [--preprocessed P] --degree D
//!     --constraints K --ext 4|5|8 --log-blowup B --queries Q --pow P
//!     [--side-pow S] [--commit-pow C] [--arity A] [--final-log L] [--cap C] [--proofs N]
//!     Proves the proxy AIR N times, verifies each proof, prints one JSON object.
//!
//! lean-fri lean-prove --log-height H --width W --degree D --constraints K --ext 4|5
//!     --log-blowup B --queries Q --pow P [--side-pow S] [--commit-pow C] [--arity A]
//!     [--final-log L] [--cap C] [--aux X] [--proofs N]
//!     Proves the proxy AIR under the LeanZK layout N times, verifies each proof,
//!     runs the rejection checks, prints one JSON object.

use std::io::{BufRead, Write};

use lean_zk::proxy::Shape;
use lean_zk::stark::{prove_and_count, Fri, QueryRequest};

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
            let mut out = prove_and_count(&shape, num("--ext", None), &fri, num("--proofs", Some(1)));
            out["peak_rss_bytes"] = serde_json::json!(lean_zk::peak_rss_bytes());
            println!("{out}");
        }
        Some("lean-prove") => {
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
            let mut out = lean_zk::lean::prove_and_count(
                &shape,
                num("--ext", None),
                &fri,
                num("--aux", Some(0)),
                num("--proofs", Some(1)),
            );
            out["peak_rss_bytes"] = serde_json::json!(lean_zk::peak_rss_bytes());
            println!("{out}");
        }
        _ => {
            eprintln!("usage: lean-fri queries < requests.jsonl | lean-fri prove|lean-prove --log-height H ...");
            std::process::exit(2);
        }
    }
}
