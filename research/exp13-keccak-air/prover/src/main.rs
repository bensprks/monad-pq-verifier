//! `exp13 check | shape | queries | prove`; one JSON object per line on stdout.

use std::io::BufRead;

use exp13_keccak_air::config::Fri;
use exp13_keccak_air::design::Design;
use exp13_keccak_air::prove::{self, hiding_chunks};
use exp13_keccak_air::security::{self, Layout, Shape};
use exp13_keccak_air::{checks, keccak, ops};
use serde::Deserialize;
use serde_json::json;

struct Args(Vec<String>);

impl Args {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.windows(2).find(|w| w[0] == key).map(|w| w[1].as_str())
    }
    fn num(&self, key: &str, default: usize) -> usize {
        self.get(key).map_or(default, |v| v.parse().unwrap_or_else(|_| panic!("{key} {v}")))
    }
    fn designs(&self) -> Vec<Design> {
        match self.get("--design") {
            Some(d) => d.split(',').map(Design::parse).collect(),
            None => Design::ALL.to_vec(),
        }
    }
    fn fri(&self) -> Fri {
        Fri {
            log_blowup: self.num("--log-blowup", 3),
            num_queries: self.num("--queries", 40),
            query_pow_bits: self.num("--query-pow", 0),
            commit_pow_bits: self.num("--commit-pow", 0),
            side_pow_bits: self.num("--side-pow", 0),
            max_log_arity: self.num("--max-log-arity", 3),
            log_final_poly_len: self.num("--log-final-poly", 2),
        }
    }
}

#[derive(Deserialize)]
struct QueryRequest {
    shape: Shape,
    layout: Layout,
    fri: Fri,
    target: f64,
}

fn main() {
    let args = Args(std::env::args().collect());
    let perms = args.num("--perms", 20);
    let seed = args.num("--seed", 7) as u64;
    match args.0.get(1).map(String::as_str) {
        Some("check") => {
            for d in args.designs() {
                println!("{}", checks::check(d, perms, seed));
            }
        }
        Some("shape") => {
            for d in args.designs() {
                let h = args.get("--log-height").map_or(d.log_height(perms, 0), |v| v.parse().unwrap());
                let st = prove::symbolic(d, h, perms);
                let degree = prove::degree(&st.constraints);
                let main_ops = ops::count(&st.constraints);
                // LogUp packs interactions into fraction columns up to the quotient's free degree
                // budget; the real count comes from a proof (`prove`), this is the static estimate.
                let lookup_columns = if st.interactions > 0 { args.num("--lookup-columns", 4) } else { 0 };
                let logup_ops = (st.interactions > 0).then(|| prove::logup_ops(&st, lookup_columns));
                println!(
                    "{}",
                    json!({
                        "design": d.name(),
                        "log_height": h,
                        "rows_used": perms * keccak::ROUNDS * d.rows_per_round(),
                        "main_width": d.main_width(),
                        "main_cells": d.main_width() << h,
                        "constraints": st.constraints.len(),
                        "degree": degree,
                        "hiding_quotient_chunks": hiding_chunks(degree),
                        "interactions_per_row": st.interactions,
                        "message_width": st.message_width,
                        "ops_main": main_ops,
                        "ops_logup_estimate": logup_ops,
                    })
                );
            }
        }
        Some("queries") => {
            // One request per stdin line: {shape, layout, fri, target}.
            for line in std::io::stdin().lock().lines() {
                let line = line.expect("stdin");
                if line.trim().is_empty() {
                    continue;
                }
                let r: QueryRequest = serde_json::from_str(&line).expect("request");
                let q = security::solve_queries(&r.shape, r.layout, &r.fri, r.target);
                let summary = q.map(|q| security::summary(&r.shape, r.layout, &Fri { num_queries: q, ..r.fri.clone() }));
                println!("{}", json!({"request": serde_json::from_str::<serde_json::Value>(&line).unwrap(), "num_queries": q, "security": summary}));
            }
        }
        Some("prove") => {
            let fri = args.fri();
            let repeat = args.num("--repeat", 1);
            let inputs = keccak::inputs(perms, seed);
            for d in args.designs() {
                let h = args.get("--log-height").map_or(d.log_height(perms, 0), |v| v.parse().unwrap());
                for _ in 0..repeat {
                    let p = prove::prove(d, &inputs, h, &fri);
                    println!("{}", p.record);
                }
            }
        }
        _ => {
            eprintln!("usage: exp13 check|shape|queries|prove [--design logup-bus,register-file,wide] [--perms 20] ...");
            std::process::exit(2);
        }
    }
}
