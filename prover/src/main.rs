//! Plonky3 HidingFriPcs (KoalaBear^5, Keccak-256) prover and flat-calldata exporter.
//!
//! Uses native EVM `KECCAK256` (`p3_keccak::Keccak256Hash`) for Merkle leaves,
//! binary Merkle internal nodes, and the `SerializingChallenger32` Fiat-Shamir sponge.
//! Every generated proof is verified by Plonky3's own Rust verifier before export.

use std::env;
use std::fs;
use std::path::PathBuf;

use monad_pq_prover::{
    Challenger, EF, F, FriConfig, MyPcs, SeedRecorder, build_pcs, encode_pcs_proof, hex_bytes,
    push_ef_le,
};
use p3_challenger::CanSample;
use p3_commit::{CommitmentOpening, MatrixOpening, OpeningRequest, Pcs, PointOpening};
use p3_field::TwoAdicField;
use p3_fri::{FriShape, PcsShape, fold_schedule};
use p3_keccak::Keccak256Hash;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde_json::json;

struct Config {
    log_height: usize,
    widths: Vec<usize>,
    num_points: Vec<usize>,
    point_sets: Vec<Vec<usize>>,
    groups: Vec<usize>,
    log_blowup: usize,
    max_log_arity: usize,
    log_final_poly_len: usize,
    num_queries: usize,
    batch_pow_bits: usize,
    commit_pow_bits: usize,
    query_pow_bits: usize,
    seed: u64,
    out_dir: Option<PathBuf>,
}

fn parse_args() -> Config {
    let args: Vec<String> = env::args().skip(1).collect();
    let get = |flag: &str, default: &str| -> String {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
            .unwrap_or_else(|| default.to_string())
    };
    let widths: Vec<usize> = get("--widths", "16,8")
        .split(',')
        .map(|s| s.parse().expect("width"))
        .collect();
    // `--point-sets` lists, per matrix, `:`-separated indices into `[zeta, zeta * g, zeta']` (`zeta'` an
    // independent point); `--points n` is shorthand for the first `n` of `[zeta, zeta * g]`.
    let point_sets: Vec<Vec<usize>> = match args
        .windows(2)
        .find(|w| w[0] == "--point-sets")
        .map(|w| w[1].as_str())
    {
        Some(sets) => sets
            .split(',')
            .map(|m| {
                m.split(':')
                    .map(|i| i.parse().expect("point index"))
                    .collect()
            })
            .collect(),
        None => get("--points", "2,1")
            .split(',')
            .map(|s| match s.parse::<usize>().expect("points") {
                1 => vec![0],
                2 => vec![0, 1],
                _ => panic!("--points supports 1 or 2 opening points per matrix; use --point-sets"),
            })
            .collect(),
    };
    assert!(
        point_sets.iter().flatten().all(|&i| i < 3),
        "point indices must be 0, 1 or 2"
    );
    let num_points: Vec<usize> = point_sets.iter().map(Vec::len).collect();
    assert_eq!(
        widths.len(),
        num_points.len(),
        "widths and points count must match"
    );
    let groups: Vec<usize> = match args
        .windows(2)
        .find(|w| w[0] == "--groups")
        .map(|w| w[1].as_str())
    {
        Some(g) => g.split(',').map(|s| s.parse().expect("group")).collect(),
        None => vec![1; widths.len()],
    };
    assert!(
        groups.iter().all(|&m| m > 0),
        "groups entries must be positive"
    );
    assert_eq!(
        groups.iter().sum::<usize>(),
        widths.len(),
        "sum(groups) must equal widths.len()"
    );
    Config {
        log_height: get("--log-height", "9").parse().unwrap(),
        widths,
        num_points,
        point_sets,
        groups,
        log_blowup: get("--log-blowup", "3").parse().unwrap(),
        max_log_arity: get("--max-log-arity", "3").parse().unwrap(),
        log_final_poly_len: get("--log-final-poly", "2").parse().unwrap(),
        num_queries: get("--queries", "12").parse().unwrap(),
        batch_pow_bits: get("--batch-pow", "8").parse().unwrap(),
        commit_pow_bits: get("--commit-pow", "8").parse().unwrap(),
        query_pow_bits: get("--query-pow", "8").parse().unwrap(),
        seed: get("--seed", "42").parse().unwrap(),
        out_dir: args
            .windows(2)
            .find(|w| w[0] == "--out-dir")
            .map(|w| PathBuf::from(&w[1])),
    }
}

fn main() {
    let cfg = parse_args();
    let mut rng = StdRng::seed_from_u64(cfg.seed);

    let (pcs, fri_params) = build_pcs(
        &mut rng,
        &FriConfig {
            log_blowup: cfg.log_blowup,
            log_final_poly_len: cfg.log_final_poly_len,
            max_log_arity: cfg.max_log_arity,
            num_queries: cfg.num_queries,
            batch_pow_bits: cfg.batch_pow_bits,
            commit_pow_bits: cfg.commit_pow_bits,
            query_pow_bits: cfg.query_pow_bits,
        },
    );

    let height = 1usize << cfg.log_height;
    // HidingFriPcs doubles the trace height with interleaved random rows, so its committed domain has size 2 * height.
    let domain = <MyPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(&pcs, height * 2);

    // Commit grouped matrices per commitment (default: one matrix per commitment).
    let mut commitments = Vec::new();
    let mut prover_datas = Vec::new();
    let mut m_idx = 0usize;
    for &g in &cfg.groups {
        let mut mats = Vec::with_capacity(g);
        for &w in &cfg.widths[m_idx..m_idx + g] {
            mats.push((domain, RowMajorMatrix::<F>::rand(&mut rng, height, w)));
        }
        let (com, data) = <MyPcs as Pcs<EF, Challenger>>::commit(&pcs, mats).expect("commit");
        commitments.push(com);
        prover_datas.push(data);
        m_idx += g;
    }

    // Seed challenger cleanly with a 32-byte initial transcript state (what an outer STARK PIOP hands to IPcsVerifier).
    let mut init_state = [0u8; 32];
    rng.fill(&mut init_state);
    // Draw distinct OOD opening points outside the coset from a separate challenger (simulating outer PIOP OOD points).
    let mut point_challenger = Challenger::from_hasher(init_state.to_vec(), Keccak256Hash {});
    let zeta: EF = point_challenger.sample();
    let g_step = F::two_adic_generator(cfg.log_height);
    let zeta_next = zeta * g_step;
    let zeta_far: EF = point_challenger.sample();
    let points = [zeta, zeta_next, zeta_far];

    let mut points_per_batch: Vec<Vec<Vec<EF>>> = Vec::with_capacity(cfg.groups.len());
    let mut p_idx = 0usize;
    for &g in &cfg.groups {
        let mut group_pts = Vec::with_capacity(g);
        for set in &cfg.point_sets[p_idx..p_idx + g] {
            group_pts.push(set.iter().map(|&i| points[i]).collect());
        }
        points_per_batch.push(group_pts);
        p_idx += g;
    }

    // Open with a challenger starting from `init_state` (matching IPcsVerifier.verifyOpening).
    let mut p_challenger = Challenger::from_hasher(init_state.to_vec(), Keccak256Hash {});
    let open_reqs: Vec<_> = prover_datas
        .iter()
        .zip(points_per_batch.iter())
        .map(|(prover_data, pts)| OpeningRequest {
            prover_data,
            points: pts.clone(),
        })
        .collect();
    let (opened_values, proof) = pcs.open(open_reqs, &mut p_challenger).expect("open");

    // Verify in Plonky3's own Rust verifier first!
    let verify_rounds: Vec<_> = commitments
        .iter()
        .zip(points_per_batch.iter())
        .zip(opened_values.iter())
        .map(|((com, pts), vals)| {
            let mat_openings = pts
                .iter()
                .zip(vals.iter())
                .map(|(p_list, v_list)| {
                    let point_openings = p_list
                        .iter()
                        .zip(v_list.iter())
                        .map(|(&point, values)| PointOpening {
                            point,
                            values: values.clone(),
                        })
                        .collect();
                    MatrixOpening {
                        domain,
                        points: point_openings,
                    }
                })
                .collect();
            CommitmentOpening {
                commitment: com.clone(),
                matrices: mat_openings,
            }
        })
        .collect();
    let mut v_challenger = Challenger::from_hasher(init_state.to_vec(), Keccak256Hash {});
    pcs.verify(verify_rounds.clone(), &proof, &mut v_challenger)
        .expect("Plonky3 verifier must accept its own proof");

    // Capture the exact domain-separator byte sequences for PcsShape and FriShape.
    let (rand_openings, _) = &proof;
    let mut full_claims = verify_rounds;
    for (round, rand_round) in full_claims.iter_mut().zip(rand_openings.iter()) {
        for (mat, rand_mat) in round.matrices.iter_mut().zip(rand_round.iter()) {
            for (pt, rand_pt) in mat.points.iter_mut().zip(rand_mat.iter()) {
                pt.values.extend(rand_pt);
            }
        }
    }
    let pcs_shape = PcsShape::from_claims(&fri_params, &full_claims);
    let mut pcs_rec = SeedRecorder::default();
    pcs_shape.domain_separator::<F, EF>().seed(&mut pcs_rec);

    // Note: HidingFriPcs doubles the committed domain height!
    let log_lde_height = cfg.log_height + 1 + cfg.log_blowup;
    let input_log_heights = vec![log_lde_height];
    let log_arities = fold_schedule(
        &input_log_heights,
        cfg.log_blowup + cfg.log_final_poly_len,
        cfg.max_log_arity,
    );
    let fri_shape = FriShape::with_schedule(&fri_params, log_arities.clone(), log_lde_height);
    let mut fri_rec = SeedRecorder::default();
    fri_shape.domain_separator::<F, EF>().seed(&mut fri_rec);

    // Pack commitments, claims, and proof into our flat EVM wire format.
    let commitment_hexes: Vec<String> = commitments
        .iter()
        .map(|cap| {
            assert_eq!(cap.roots().len(), 1, "cap_height must be 0");
            hex_bytes(&cap.roots()[0])
        })
        .collect();

    let mut claims_bytes = Vec::new();
    let mut claims_layout = Vec::new();
    for (pts_batch, vals_batch) in points_per_batch.iter().zip(opened_values.iter()) {
        for (pts_mat, vals_mat) in pts_batch.iter().zip(vals_batch.iter()) {
            for (&pt, vals) in pts_mat.iter().zip(vals_mat.iter()) {
                push_ef_le(&mut claims_bytes, &mut claims_layout, pt);
                for &v in vals {
                    push_ef_le(&mut claims_bytes, &mut claims_layout, v);
                }
            }
        }
    }

    let wire = encode_pcs_proof(&proof, cfg.num_queries, log_arities.len());
    let proof_bytes = wire.bytes;

    let matrices_per_commitment = cfg.groups;

    // Proof and claims are raw `proof.bin` / `claims.bin` next to a metadata-only `fixture.json`;
    // printed to stdout they are inlined as hex instead.
    let mut report = json!({
        "config": {
            "log_trace_height": cfg.log_height,
            "log_lde_height": log_lde_height,
            "log_blowup": cfg.log_blowup,
            "max_log_arity": cfg.max_log_arity,
            "log_final_poly_len": cfg.log_final_poly_len,
            "num_queries": cfg.num_queries,
            "batch_pow_bits": cfg.batch_pow_bits,
            "commit_pow_bits": cfg.commit_pow_bits,
            "query_pow_bits": cfg.query_pow_bits,
            "public_widths": cfg.widths,
            "num_points": cfg.num_points,
            "matrices_per_commitment": matrices_per_commitment,
            "log_arities": log_arities,
            "pcs_seed": hex_bytes(&pcs_rec.0),
            "fri_seed": hex_bytes(&fri_rec.0),
        },
        "transcript_state": hex_bytes(&init_state),
        "commitments": commitment_hexes,
        "proof_bytes": proof_bytes.len(),
        "claims_bytes": claims_bytes.len(),
        "sections": wire.sections,
        "proof_layout_count": wire.layout.len(),
    });

    if let Some(dir) = cfg.out_dir {
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(
            dir.join("fixture.json"),
            serde_json::to_string_pretty(&report).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("proof.bin"), &proof_bytes).unwrap();
        fs::write(dir.join("claims.bin"), &claims_bytes).unwrap();
        fs::write(
            dir.join("layout.json"),
            serde_json::to_string(&wire.layout).unwrap(),
        )
        .unwrap();
    } else {
        let obj = report.as_object_mut().unwrap();
        obj.insert("claims".into(), json!(hex_bytes(&claims_bytes)));
        obj.insert("proof".into(), json!(hex_bytes(&proof_bytes)));
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    }
}
