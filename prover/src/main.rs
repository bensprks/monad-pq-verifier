//! Plonky3 HidingFriPcs (KoalaBear^5, Keccak-256) prover and flat-calldata exporter.
//!
//! Uses native EVM `KECCAK256` (`p3_keccak::Keccak256Hash`) for Merkle leaves,
//! binary Merkle internal nodes, and the `SerializingChallenger32` Fiat-Shamir sponge.
//! Every generated proof is verified by Plonky3's own Rust verifier before export.

use std::env;
use std::fs;
use std::path::PathBuf;

use p3_challenger::{CanObserve, CanSample, HashChallenger, SerializingChallenger32};
use p3_commit::{
    CommitmentOpening, ExtensionMmcs, MatrixOpening, OpeningRequest, Pcs, PointOpening,
};
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeField32, TwoAdicField};
use p3_fri::{FriParameters, FriShape, HidingFriPcs, PcsShape, fold_schedule};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde_json::{Value, json};

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<F>;
type ByteHash = Keccak256Hash;
type FieldHash = SerializingHasher<ByteHash>;
type Compress = CompressionFunctionFromHasher<ByteHash, 2, 32>;

/// 5 KoalaBear elements = 155 bits of salt per Merkle leaf.
const SALT_ELEMS: usize = 5;
/// At least `EF::DIMENSION = 5` random codewords per hiding commitment.
const RANDOM_CODEWORDS: usize = 5;

type ValMmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, SALT_ELEMS>;
type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
type Dft = Radix2DitParallel<F>;
type MyPcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, ByteHash, 32>>;

/// Recording wrapper that captures the exact byte sequence a Plonky3 `DomainSeparator::seed`
/// absorbs into `SerializingChallenger32<KoalaBear, ...>`.
#[derive(Default)]
struct SeedRecorder(Vec<u8>);

impl CanObserve<F> for SeedRecorder {
    fn observe(&mut self, value: F) {
        self.0.extend_from_slice(&value.to_unique_u32().to_le_bytes());
    }
}

fn push_field_le(out: &mut Vec<u8>, layout: &mut Vec<Value>, f: F) {
    layout.push(json!({"offset": out.len(), "size": 4, "modulus": F::ORDER_U32, "endian": "le"}));
    out.extend_from_slice(&f.to_unique_u32().to_le_bytes());
}

fn push_ef_le(out: &mut Vec<u8>, layout: &mut Vec<Value>, e: EF) {
    for &c in e.as_basis_coefficients_slice() {
        push_field_le(out, layout, c);
    }
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2 + 2);
    s.push_str("0x");
    for &x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

struct Config {
    log_height: usize,
    widths: Vec<usize>,
    num_points: Vec<usize>,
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
    let num_points: Vec<usize> = get("--points", "2,1")
        .split(',')
        .map(|s| s.parse().expect("points"))
        .collect();
    assert_eq!(widths.len(), num_points.len(), "widths and points count must match");
    Config {
        log_height: get("--log-height", "9").parse().unwrap(),
        widths,
        num_points,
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

    let make_mmcs = |r: &mut StdRng| {
        let mut s = [0u8; 32];
        r.fill(&mut s);
        ValMmcs::new(
            FieldHash::new(Keccak256Hash {}),
            Compress::new(Keccak256Hash {}),
            0,
            StdRng::from_seed(s),
        )
    };
    let input_mmcs = make_mmcs(&mut rng);
    let fri_mmcs = ChallengeMmcs::new(make_mmcs(&mut rng));
    let fri_params = FriParameters {
        log_blowup: cfg.log_blowup,
        log_final_poly_len: cfg.log_final_poly_len,
        max_log_arity: cfg.max_log_arity,
        num_queries: cfg.num_queries,
        batch_proof_of_work_bits: cfg.batch_pow_bits,
        commit_proof_of_work_bits: cfg.commit_pow_bits,
        query_proof_of_work_bits: cfg.query_pow_bits,
        mmcs: fri_mmcs,
    };
    let mut pcs_seed = [0u8; 32];
    rng.fill(&mut pcs_seed);
    let pcs = MyPcs::new(
        Dft::default(),
        input_mmcs,
        fri_params.clone(),
        RANDOM_CODEWORDS,
        StdRng::from_seed(pcs_seed),
    );

    let height = 1usize << cfg.log_height;
    // HidingFriPcs doubles the trace height with interleaved random rows, so its committed domain has size 2 * height.
    let domain = <MyPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(&pcs, height * 2);

    // Commit one matrix per batch (mirrors Plonky3 STARK batches: e.g. trace + quotient).
    let mut commitments = Vec::new();
    let mut prover_datas = Vec::new();
    for &w in &cfg.widths {
        let mat = RowMajorMatrix::<F>::rand(&mut rng, height, w);
        let (com, data) =
            <MyPcs as Pcs<EF, Challenger>>::commit(&pcs, vec![(domain, mat)]).expect("commit");
        commitments.push(com);
        prover_datas.push(data);
    }

    // Seed challenger cleanly with a 32-byte initial transcript state (what an outer STARK PIOP hands to IPcsVerifier).
    let mut init_state = [0u8; 32];
    rng.fill(&mut init_state);
    // Draw distinct OOD opening points outside the coset from a separate challenger (simulating outer PIOP OOD points).
    let mut point_challenger = Challenger::from_hasher(init_state.to_vec(), Keccak256Hash {});
    let zeta: EF = point_challenger.sample();
    let g_step = F::two_adic_generator(cfg.log_height);
    let zeta_next = zeta * g_step;

    let points_per_batch: Vec<Vec<Vec<EF>>> = cfg
        .num_points
        .iter()
        .map(|&np| match np {
            1 => vec![vec![zeta]],
            2 => vec![vec![zeta, zeta_next]],
            _ => panic!("only 1 or 2 opening points per matrix supported in exporter"),
        })
        .collect();

    // Open with a challenger starting from `init_state` (matching IPcsVerifier.verifyOpening).
    let mut p_challenger = Challenger::from_hasher(init_state.to_vec(), Keccak256Hash {});
    let open_reqs: Vec<_> = prover_datas
        .iter()
        .zip(points_per_batch.iter())
        .map(|(prover_data, pts)| OpeningRequest { prover_data, points: pts.clone() })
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
                        .map(|(&point, values)| PointOpening { point, values: values.clone() })
                        .collect();
                    MatrixOpening { domain, points: point_openings }
                })
                .collect();
            CommitmentOpening { commitment: com.clone(), matrices: mat_openings }
        })
        .collect();
    let mut v_challenger = Challenger::from_hasher(init_state.to_vec(), Keccak256Hash {});
    pcs.verify(verify_rounds.clone(), &proof, &mut v_challenger)
        .expect("Plonky3 verifier must accept its own proof");

    // Capture the exact domain-separator byte sequences for PcsShape and FriShape.
    let (rand_openings, fri_proof) = &proof;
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

    let mut proof_bytes = Vec::new();
    let mut proof_layout = Vec::new();
    let mut sections = serde_json::Map::new();

    // Section 1: Hiding random-codeword openings
    let s1 = proof_bytes.len();
    for rand_round in rand_openings {
        for rand_mat in rand_round {
            for rand_pt in rand_mat {
                assert_eq!(rand_pt.len(), RANDOM_CODEWORDS);
                for &v in rand_pt {
                    push_ef_le(&mut proof_bytes, &mut proof_layout, v);
                }
            }
        }
    }
    sections.insert("random_openings".into(), json!([s1, proof_bytes.len()]));

    // Section 2: Batch PoW witness
    let s2 = proof_bytes.len();
    push_field_le(&mut proof_bytes, &mut proof_layout, fri_proof.batch_pow_witness);
    sections.insert("batch_pow".into(), json!([s2, proof_bytes.len()]));

    // Section 3: FRI commit phase roots + commit PoW witnesses
    let s3 = proof_bytes.len();
    assert_eq!(fri_proof.commit_phase_commits.len(), log_arities.len());
    assert_eq!(fri_proof.commit_pow_witnesses.len(), log_arities.len());
    for (cap, &pow_w) in fri_proof
        .commit_phase_commits
        .iter()
        .zip(fri_proof.commit_pow_witnesses.iter())
    {
        assert_eq!(cap.roots().len(), 1);
        proof_bytes.extend_from_slice(&cap.roots()[0]);
        push_field_le(&mut proof_bytes, &mut proof_layout, pow_w);
    }
    sections.insert("commit_phase".into(), json!([s3, proof_bytes.len()]));

    // Section 4: Final polynomial
    let s4 = proof_bytes.len();
    for &c in &fri_proof.final_poly {
        push_ef_le(&mut proof_bytes, &mut proof_layout, c);
    }
    sections.insert("final_poly".into(), json!([s4, proof_bytes.len()]));

    // Section 5: Query PoW witness
    let s5 = proof_bytes.len();
    push_field_le(&mut proof_bytes, &mut proof_layout, fri_proof.query_pow_witness);
    sections.insert("query_pow".into(), json!([s5, proof_bytes.len()]));

    // Section 6: Input batch openings (rows + salts + pruned Merkle siblings)
    let s6 = proof_bytes.len();
    for batch in &fri_proof.input_openings {
        let (salts, pruned) = &batch.opening_proof;
        assert_eq!(batch.opened_values.len(), cfg.num_queries);
        assert_eq!(salts.len(), cfg.num_queries);
        for (q_rows, q_salts) in batch.opened_values.iter().zip(salts.iter()) {
            for (row, salt) in q_rows.iter().zip(q_salts.iter()) {
                for &v in row {
                    push_field_le(&mut proof_bytes, &mut proof_layout, v);
                }
                assert_eq!(salt.len(), SALT_ELEMS);
                for &sv in salt {
                    push_field_le(&mut proof_bytes, &mut proof_layout, sv);
                }
            }
        }
        let n_sibs = u16::try_from(pruned.sibling_hashes.len()).expect("siblings fit u16");
        proof_bytes.extend_from_slice(&n_sibs.to_be_bytes());
        for sib in &pruned.sibling_hashes {
            proof_bytes.extend_from_slice(sib);
        }
    }
    sections.insert("input_openings".into(), json!([s6, proof_bytes.len()]));

    // Section 7: FRI commit-phase openings (sibling EF5s + salts + pruned Merkle siblings)
    let s7 = proof_bytes.len();
    for opening in &fri_proof.commit_phase_openings {
        let (salts, pruned) = &opening.opening_proof;
        assert_eq!(opening.sibling_values.len(), cfg.num_queries);
        assert_eq!(salts.len(), cfg.num_queries);
        for (sib_vals, q_salts) in opening.sibling_values.iter().zip(salts.iter()) {
            for &sv in sib_vals {
                push_ef_le(&mut proof_bytes, &mut proof_layout, sv);
            }
            assert_eq!(q_salts.len(), 1);
            assert_eq!(q_salts[0].len(), SALT_ELEMS);
            for &s in &q_salts[0] {
                push_field_le(&mut proof_bytes, &mut proof_layout, s);
            }
        }
        let n_sibs = u16::try_from(pruned.sibling_hashes.len()).expect("siblings fit u16");
        proof_bytes.extend_from_slice(&n_sibs.to_be_bytes());
        for sib in &pruned.sibling_hashes {
            proof_bytes.extend_from_slice(sib);
        }
    }
    sections.insert("fri_openings".into(), json!([s7, proof_bytes.len()]));

    let report = json!({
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
            "log_arities": log_arities,
            "pcs_seed": hex_bytes(&pcs_rec.0),
            "fri_seed": hex_bytes(&fri_rec.0),
        },
        "transcript_state": hex_bytes(&init_state),
        "commitments": commitment_hexes,
        "claims": hex_bytes(&claims_bytes),
        "proof": hex_bytes(&proof_bytes),
        "proof_bytes": proof_bytes.len(),
        "claims_bytes": claims_bytes.len(),
        "sections": sections,
        "proof_layout_count": proof_layout.len(),
    });

    if let Some(dir) = cfg.out_dir {
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("fixture.json"), serde_json::to_string_pretty(&report).unwrap()).unwrap();
        fs::write(dir.join("proof.bin"), &proof_bytes).unwrap();
        fs::write(dir.join("claims.bin"), &claims_bytes).unwrap();
        fs::write(dir.join("layout.json"), serde_json::to_string(&proof_layout).unwrap()).unwrap();
    } else {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    }
}
