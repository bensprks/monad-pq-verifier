//! Command-line parameters and one concrete instantiation per (arity, digest) pair.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use p3_challenger::{CanObserve, CanSample, SerializingChallenger32};
use p3_commit::MultilinearPcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::PrimeField32;
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_sumcheck::layout::{Layout, SuffixProver, Table, Witness};
use p3_sumcheck::{OpeningBatch, OpeningProtocol, PrescribedPointPcs, TableShape, TableSpec};
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_whir::parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption, WhirConfig};
use p3_whir::pcs::prover::WhirProver;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Value, json};

use crate::trace::{self, TraceInner};

pub type F = KoalaBear;
pub type EF5 = QuinticTrinomialExtensionField<F>;
pub type Challenger = SerializingChallenger32<F, TraceInner>;

#[derive(Clone, Debug)]
pub struct Params {
    pub k: usize,
    pub lir: usize,
    pub ff: usize,
    pub arity: usize,
    pub digest: usize,
    pub pow: usize,
    pub profile: usize,
    /// Requested per-term level; when unset, the smallest level whose union bound reaches the
    /// profile is searched for.
    pub security_level: Option<usize>,
    pub n: usize,
    pub out: Option<String>,
    pub seed: Option<u64>,
    pub reps: usize,
}

impl Params {
    pub fn parse(args: &[String]) -> Self {
        let mut p = Params {
            k: 16,
            lir: 2,
            ff: 4,
            arity: 2,
            digest: 32,
            pow: 20,
            profile: 100,
            security_level: None,
            n: 1,
            out: None,
            seed: None,
            reps: 1,
        };
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let mut val = || it.next().unwrap_or_else(|| panic!("{flag} needs a value")).clone();
            match flag.as_str() {
                "--k" => p.k = val().parse().unwrap(),
                "--lir" => p.lir = val().parse().unwrap(),
                "--ff" => p.ff = val().parse().unwrap(),
                "--arity" => p.arity = val().parse().unwrap(),
                "--digest" => p.digest = val().parse().unwrap(),
                "--pow" => p.pow = val().parse().unwrap(),
                "--profile" => p.profile = val().parse().unwrap(),
                "--security-level" => p.security_level = Some(val().parse().unwrap()),
                "--n" => p.n = val().parse().unwrap(),
                "--out" => p.out = Some(val()),
                "--seed" => p.seed = Some(val().parse().unwrap()),
                "--reps" => p.reps = val().parse().unwrap(),
                // Read by the `zk` subcommand itself.
                "--ell-zk" | "--mask-lir" => {
                    val();
                }
                "--octic" => {}
                other => panic!("unknown option {other}"),
            }
        }
        assert!(p.arity == 2 || p.arity == 4, "--arity must be 2 or 4");
        assert!(p.digest == 32 || p.digest == 20, "--digest must be 32 or 20");
        p
    }

    pub fn label(&self) -> String {
        format!(
            "k{}_lir{}_ff{}_a{}_d{}_pow{}_p{}",
            self.k, self.lir, self.ff, self.arity, self.digest, self.pow, self.profile
        )
    }
}

/// Keccak-256 truncated to its first 20 bytes. Only a reference point: a 160-bit digest gives at
/// most 80 bits of collision resistance and fails both profiles.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keccak20;

impl CryptographicHasher<u8, [u8; 20]> for Keccak20 {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 20] {
        let full = Keccak256Hash.hash_iter(input);
        full[..20].try_into().unwrap()
    }
}

pub fn fresh_challenger(log: Option<trace::Log>) -> Challenger {
    SerializingChallenger32::new(TraceInner::new(log))
}

pub fn os_seed() -> u64 {
    use std::io::Read;
    let mut b = [0u8; 8];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    u64::from_le_bytes(b)
}

pub fn protocol_params(p: &Params, security_level: usize) -> ProtocolParameters {
    ProtocolParameters {
        starting_log_inv_rate: p.lir,
        round_log_inv_rates: vec![],
        folding_factor: FoldingFactor::Constant(p.ff),
        soundness_type: SecurityAssumption::JohnsonBound,
        security_level,
        pow_bits: p.pow,
    }
}

pub fn protocol(p: &Params) -> OpeningProtocol {
    OpeningProtocol::new(vec![TableSpec::new(
        TableShape::new(p.k, 1),
        vec![OpeningBatch::new(vec![0], vec![])],
    )])
}

type Layout1 = SuffixProver<F, EF5>;

macro_rules! instance {
    ($modname:ident, $n:literal, $digest:literal, $hasher:ty, $hasher_new:expr) => {
        pub mod $modname {
            use super::*;

            pub type Hash = SerializingHasher<$hasher>;
            pub type Compress = CompressionFunctionFromHasher<$hasher, $n, $digest>;
            pub type Mmcs = MerkleTreeMmcs<F, u8, Hash, Compress, $n, $digest>;
            pub type Pcs = WhirProver<EF5, F, Radix2DFTSmallBatch<F>, Mmcs, Challenger, Layout1>;
            pub type Config = WhirConfig<EF5, F, Challenger>;

            pub fn mmcs() -> Mmcs {
                Mmcs::new(Hash::new($hasher_new), Compress::new($hasher_new), 0)
            }

            /// The configuration at a given per-term level, or why there is none.
            pub fn config_at(p: &Params, level: usize) -> Result<Config, String> {
                Config::new(p.k, protocol_params(p, level)).map_err(|e| format!("{e:?}"))
            }

            /// Smallest per-term level whose union bound over every error term reaches the
            /// profile, unless a level was given.
            pub fn choose(p: &Params) -> Result<(usize, Config), String> {
                if let Some(level) = p.security_level {
                    return config_at(p, level).map(|c| (level, c));
                }
                let mut last_err = String::new();
                for level in p.profile..p.profile + 16 {
                    match config_at(p, level) {
                        Ok(c) => {
                            let s = crate::security::terms::<EF5, _>(&c, 1);
                            if s.total_bits >= p.profile as f64 {
                                return Ok((level, c));
                            }
                        }
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }

            /// Arity schedule of each queried tree (rounds, then the final one), as the Merkle
            /// multiproof walks it.
            pub fn merkle_json(config: &Config) -> Value {
                let m = mmcs();
                let mut sites: Vec<(usize, usize)> = config
                    .round_parameters()
                    .iter()
                    .map(|r| (r.domain_size, r.folding_factor))
                    .collect();
                let fin = config.final_round_config();
                sites.push((fin.domain_size, fin.folding_factor));
                let schedules: Vec<Value> = sites
                    .iter()
                    .map(|&(domain, ff)| {
                        let dims = [p3_matrix::Dimensions { height: domain >> ff, width: 1 << ff }];
                        json!({"height": domain >> ff, "width": 1usize << ff, "arity_schedule": m.proof_arity_schedule(&dims).unwrap()})
                    })
                    .collect();
                json!({"arity": $n, "digest_bytes": $digest, "sites": schedules})
            }

            pub fn pcs(config: Config) -> Pcs {
                let dft = Radix2DFTSmallBatch::<F>::new(1 << config.max_fft_size());
                Pcs::new(config, dft, mmcs())
            }

            pub fn report(p: &Params) -> Value {
                match choose(p) {
                    Err(e) => json!({"label": p.label(), "feasible": false, "error": e}),
                    Ok((level, config)) => {
                        let s = crate::security::terms::<EF5, _>(&config, 1);
                        let pcs = pcs(config.clone());
                        let plonky3_bits = pcs
                            .prescribed_security(&protocol(p))
                            .map(|e| e.terms.iter().map(|t| t.bits.bits()).fold(f64::INFINITY, f64::min));
                        json!({
                            "label": p.label(),
                            "feasible": true,
                            "security_level_requested": level,
                            "plonky3_prescribed_bits": plonky3_bits,
                            "security": s.to_json(),
                            "schedule": crate::security::schedule_json(&config),
                            "merkle": merkle_json(&config),
                            "field": field_json(),
                        })
                    }
                }
            }

            /// The witness: one random column of 2^k base-field values. Not part of the timed
            /// proving work.
            pub fn witness(p: &Params, seed: u64) -> Witness<F> {
                let mut rng = StdRng::seed_from_u64(seed);
                let table = Table::<F>::rand(&mut rng, 1, p.k);
                Layout1::new_witness(vec![table], p.ff)
            }

            /// Commit and open: the work a client does from witness to proof.
            pub fn prove_witness(pcs: &Pcs, p: &Params, witness: Witness<F>) -> (
                <Pcs as MultilinearPcs<EF5, Challenger>>::Commitment,
                <Pcs as MultilinearPcs<EF5, Challenger>>::Proof,
            ) {
                let mut ch = fresh_challenger(None);
                let (commitment, data) = pcs.commit(witness, &mut ch).unwrap();
                let proof = pcs.open(data, protocol(p), &mut ch).unwrap();
                (commitment, proof)
            }

            /// Plonky3's own verifier, untraced.
            pub fn verify(
                pcs: &Pcs,
                p: &Params,
                commitment: &<Pcs as MultilinearPcs<EF5, Challenger>>::Commitment,
                proof: &<Pcs as MultilinearPcs<EF5, Challenger>>::Proof,
            ) -> bool {
                let mut ch = fresh_challenger(None);
                pcs.verify(commitment, proof, &mut ch, protocol(p)).is_ok()
            }

            pub fn prove_one(pcs: &Pcs, p: &Params, seed: u64) -> (
                <Pcs as MultilinearPcs<EF5, Challenger>>::Commitment,
                <Pcs as MultilinearPcs<EF5, Challenger>>::Proof,
                f64,
            ) {
                let w = witness(p, seed);
                let t = Instant::now();
                let (commitment, proof) = prove_witness(pcs, p, w);
                (commitment, proof, t.elapsed().as_secs_f64() * 1e3)
            }

            pub fn verify_traced(
                pcs: &Pcs,
                p: &Params,
                commitment: &<Pcs as MultilinearPcs<EF5, Challenger>>::Commitment,
                proof: &<Pcs as MultilinearPcs<EF5, Challenger>>::Proof,
            ) -> Vec<trace::Event> {
                let log: trace::Log = Arc::new(Mutex::new(Vec::new()));
                let mut ch = fresh_challenger(Some(log.clone()));
                pcs.verify(commitment, proof, &mut ch, protocol(p)).expect("Plonky3 rejects its own proof");
                // One more draw pins the end state: if the record missed a step, replaying it
                // would not reproduce this byte.
                let _: F = ch.sample();
                let _ = &mut ch as &mut dyn CanObserve<F>;
                let events = log.lock().unwrap().clone();
                events
            }

            pub fn prove_all(p: &Params) {
                let (level, config) = choose(p).expect("infeasible configuration");
                let out = p.out.clone().expect("--out DIR");
                std::fs::create_dir_all(&out).unwrap();
                let report = report(p);
                std::fs::write(format!("{out}/config.json"), serde_json::to_string_pretty(&report).unwrap()).unwrap();
                let pcs = pcs(config.clone());
                for i in 0..p.n {
                    let seed = match p.seed { Some(s) => s + i as u64, None => os_seed() };
                    let (commitment, proof, ms) = prove_one(&pcs, p, seed);
                    let events = verify_traced(&pcs, p, &commitment, &proof);
                    let pj = crate::export::proof_json::<$digest, Mmcs>(&commitment, &proof);
                    std::fs::write(format!("{out}/proof_{i:03}.json"), serde_json::to_string(&pj).unwrap()).unwrap();
                    std::fs::write(format!("{out}/trace_{i:03}.json"), serde_json::to_string(&trace::to_json(&events)).unwrap()).unwrap();
                    let postcard_len = postcard::to_allocvec(&proof).unwrap().len();
                    eprintln!("proof {i}: seed {seed}, {ms:.0} ms, postcard {postcard_len} B, level {level}");
                }
            }

            pub fn bench(p: &Params) -> Value {
                let (level, config) = match choose(p) {
                    Ok(x) => x,
                    Err(e) => return json!({"label": p.label(), "feasible": false, "error": e}),
                };
                let pcs = pcs(config);
                let mut times = Vec::new();
                for r in 0..p.reps.max(1) {
                    // --seed s proves seeds s, s+1, ...: the same witnesses the WASM runners prove.
                    let seed = match p.seed { Some(s) => s + r as u64, None => os_seed().wrapping_add(r as u64) };
                    let (_, _, ms) = prove_one(&pcs, p, seed);
                    times.push(ms);
                }
                json!({"label": p.label(), "feasible": true, "security_level_requested": level, "prove_ms": times})
            }
        }
    };
}

instance!(a2d32, 2, 32, Keccak256Hash, Keccak256Hash);
instance!(a4d32, 4, 32, Keccak256Hash, Keccak256Hash);
instance!(a2d20, 2, 20, Keccak20, Keccak20);
instance!(a4d20, 4, 20, Keccak20, Keccak20);

macro_rules! dispatch {
    ($p:expr, $f:ident) => {
        match ($p.arity, $p.digest) {
            (2, 32) => a2d32::$f($p),
            (4, 32) => a4d32::$f($p),
            (2, 20) => a2d20::$f($p),
            (4, 20) => a4d20::$f($p),
            _ => unreachable!(),
        }
    };
}

/// Field constants the EVM verifier needs: the modulus and the two-adic generators.
pub fn field_json() -> Value {
    use p3_field::TwoAdicField;
    json!({
        "modulus": F::ORDER_U32,
        "extension_degree": 5,
        "two_adic_generators": (0..=F::TWO_ADICITY).map(|b| F::two_adic_generator(b).as_canonical_u32()).collect::<Vec<_>>(),
    })
}

pub fn dispatch_config(p: &Params) -> Value {
    dispatch!(p, report)
}

pub fn dispatch_prove(p: &Params) {
    dispatch!(p, prove_all)
}

pub fn dispatch_bench(p: &Params) -> Value {
    dispatch!(p, bench)
}

/// Time the grinding search alone: the expected cost of one `bits`-bit witness, averaged over
/// `reps` independent sponge states.
pub fn grind_bench(p: &Params) -> Value {
    use p3_challenger::GrindingChallenger;
    let mut times = Vec::new();
    let mut base = fresh_challenger(None);
    base.observe(F::from_u32(os_seed() as u32 & 0x3fff_ffff));
    for r in 0..p.reps.max(1) {
        let mut ch = base.clone();
        ch.observe(F::from_u32(r as u32));
        let t = Instant::now();
        let w = ch.grind(p.pow);
        times.push(t.elapsed().as_secs_f64() * 1e3);
        assert!(w.as_canonical_u32() < F::ORDER_U32);
    }
    json!({"bits": p.pow, "reps": times.len(), "grind_ms": times})
}

use p3_field::PrimeCharacteristicRing;
