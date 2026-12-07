//! Experiment 11: Plonky3's hiding WHIR (`HidingWhirPcs`, ePrint 2026/391) against plain WHIR on
//! the `whir-open-2^k` workload, over several fields and mask settings.
//!
//! One invocation proves one configuration and prints one JSON line:
//! - the plain WHIR schedule at the smallest per-term level whose union bound reaches the profile
//!   (as in experiment 03), with every error term;
//! - the hiding configuration Plonky3 derives from that schedule and the mask parameters: the
//!   per-oracle randomness, the mask codes and the spot-check count;
//! - Plonky3's own hiding soundness reports (the base case, and each intermediate source);
//! - a census of one plain proof and one hiding proof (field elements and digest bytes, by
//!   section), each checked first by Plonky3's verifier.
//!
//! No timing is recorded.
//!
//! Usage: hiding-whir --field {kb5,kb8,gl3} --k K --lir R --ff 4 --pow BITS --profile {100,128}
//!                    --masks L:M[,L:M...] [--n N] [--calldata-dir DIR]
//! where each `L:M` is one mask setting: `ell_zk` = L and `mask_log_inv_rate` = M. With `--n`,
//! each mask setting is proved N times; with `--calldata-dir`, each hiding proof's calldata is
//! written as hex for the on-chain measurement.

mod census;
mod security;

use p3_challenger::{HashChallenger, SerializingChallenger32, SerializingChallenger64};
use p3_commit::MultilinearPcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::{BinomialExtensionField, CubicTrinomialExtensionField, QuinticTrinomialExtensionField};
use p3_goldilocks::Goldilocks;
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::layout::{Layout, SuffixProver, Table};
use p3_sumcheck::{OpeningBatch, OpeningProtocol, TableShape, TableSpec};
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_whir::parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption, WhirConfig};
use p3_whir::pcs::prover::WhirProver;
use p3_whir::pcs::zk::{HidingWhirPcs, ZkParameters, ZkWhirConfig};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Value, json};

use census::Census;

#[derive(Clone, Debug)]
struct Params {
    field: String,
    k: usize,
    lir: usize,
    ff: usize,
    pow: usize,
    profile: usize,
    /// (ell_zk, mask_log_inv_rate) pairs.
    masks: Vec<(usize, usize)>,
    /// Hiding proofs per mask setting, each from fresh randomness.
    n: usize,
    /// Where to write each hiding proof's calldata, as hex.
    calldata_dir: Option<String>,
}

impl Params {
    fn parse(args: &[String]) -> Self {
        let mut p = Params {
            field: "kb5".into(),
            k: 16,
            lir: 2,
            ff: 4,
            pow: 24,
            profile: 100,
            masks: vec![(16, 5)],
            n: 1,
            calldata_dir: None,
        };
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let mut val = || it.next().unwrap_or_else(|| panic!("{flag} needs a value")).clone();
            match flag.as_str() {
                "--field" => p.field = val(),
                "--k" => p.k = val().parse().unwrap(),
                "--lir" => p.lir = val().parse().unwrap(),
                "--ff" => p.ff = val().parse().unwrap(),
                "--pow" => p.pow = val().parse().unwrap(),
                "--profile" => p.profile = val().parse().unwrap(),
                "--masks" => {
                    p.masks = val()
                        .split(',')
                        .map(|m| {
                            let (l, r) = m.split_once(':').expect("--masks takes L:M pairs");
                            (l.parse().unwrap(), r.parse().unwrap())
                        })
                        .collect()
                }
                "--n" => p.n = val().parse().unwrap(),
                "--calldata-dir" => p.calldata_dir = Some(val()),
                other => panic!("unknown option {other}"),
            }
        }
        assert!(p.n >= 1, "--n must be at least 1");
        p
    }

    fn label(&self) -> String {
        format!("{}_k{}_lir{}_ff{}_pow{}_p{}", self.field, self.k, self.lir, self.ff, self.pow, self.profile)
    }

    fn protocol_params(&self, security_level: usize) -> ProtocolParameters {
        ProtocolParameters {
            starting_log_inv_rate: self.lir,
            round_log_inv_rates: vec![],
            folding_factor: FoldingFactor::Constant(self.ff),
            soundness_type: SecurityAssumption::JohnsonBound,
            security_level,
            pow_bits: self.pow,
        }
    }

    fn opening_protocol(&self) -> OpeningProtocol {
        OpeningProtocol::new(vec![TableSpec::new(TableShape::new(self.k, 1), vec![OpeningBatch::new(vec![0], vec![])])])
    }
}

/// A ChaCha12 generator (`StdRng`) keyed with 32 bytes from the OS.
fn os_rng() -> StdRng {
    use std::io::Read;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut seed).unwrap();
    StdRng::from_seed(seed)
}

type Hash = SerializingHasher<Keccak256Hash>;
type Compress = CompressionFunctionFromHasher<Keccak256Hash, 2, 32>;

/// One concrete field: base field, extension, challenger, and the salt every hiding Merkle leaf
/// carries (the fewest base elements with at least 128 bits).
macro_rules! instance {
    ($modname:ident, $f:ty, $ef:ty, $challenger:ty, $salt:literal) => {
        mod $modname {
            use super::*;

            pub type F = $f;
            pub type EF = $ef;
            pub type Challenger = $challenger;
            pub const SALT_ELEMS: usize = $salt;
            type Mmcs = MerkleTreeMmcs<F, u8, Hash, Compress, 2, 32>;
            type HidingMmcs = MerkleTreeHidingMmcs<F, u8, Hash, Compress, StdRng, 2, 32, $salt>;
            type Plain = WhirProver<EF, F, Radix2DFTSmallBatch<F>, Mmcs, Challenger, SuffixProver<F, EF>>;
            type Hiding = HidingWhirPcs<EF, F, Radix2DFTSmallBatch<F>, HidingMmcs, Challenger, StdRng>;

            fn challenger() -> Challenger {
                <$challenger>::new(HashChallenger::new(vec![], Keccak256Hash))
            }

            fn mmcs() -> Mmcs {
                Mmcs::new(Hash::new(Keccak256Hash), Compress::new(Keccak256Hash), 0)
            }

            fn hiding_mmcs() -> HidingMmcs {
                HidingMmcs::new(Hash::new(Keccak256Hash), Compress::new(Keccak256Hash), 0, os_rng())
            }

            /// Smallest per-term level whose plain union bound reaches the profile (experiment 03).
            fn choose(p: &Params) -> Result<(usize, WhirConfig<EF, F, Challenger>), String> {
                let mut last_err = String::new();
                for level in p.profile..p.profile + 16 {
                    match WhirConfig::<EF, F, Challenger>::new(p.k, p.protocol_params(level)) {
                        Ok(c) => {
                            if security::terms(&c, 1).total_bits >= p.profile as f64 {
                                return Ok((level, c));
                            }
                        }
                        Err(e) => last_err = format!("{e:?}"),
                    }
                }
                Err(last_err)
            }

            fn plain(p: &Params, config: WhirConfig<EF, F, Challenger>) -> Value {
                let fft = config.max_fft_size();
                let pcs = Plain::new(config, Radix2DFTSmallBatch::<F>::new(1 << fft), mmcs());
                let mut rng = os_rng();
                let table = Table::<F>::rand(&mut rng, 1, p.k);
                let witness = SuffixProver::<F, EF>::new_witness(vec![table], p.ff);
                let mut ch = challenger();
                let (commitment, data) = pcs.commit(witness, &mut ch).unwrap();
                let proof = pcs.open(data, p.opening_protocol(), &mut ch).unwrap();
                let mut vch = challenger();
                pcs.verify(&commitment, &proof, &mut vch, p.opening_protocol()).expect("plain proof rejected");
                let census = Census::of(&proof);
                json!({
                    "census": census.to_json(),
                    "postcard_bytes": postcard::to_allocvec(&proof).unwrap().len(),
                    "calldata_bytes": census.bytes.len(),
                })
            }

            fn hiding(p: &Params, level: usize, fft: usize, (ell_zk, mask_lir): (usize, usize)) -> Value {
                let zk = ZkParameters { ell_zk, mask_log_inv_rate: mask_lir };
                let config = match ZkWhirConfig::<EF, F, Challenger>::new(p.k, p.protocol_params(level), zk) {
                    Ok(c) => c,
                    Err(e) => return json!({"ell_zk": ell_zk, "mask_lir": mask_lir, "feasible": false, "error": format!("{e:?}")}),
                };
                let shape = |s: p3_whir::pcs::zk::MaskCodeShape| {
                    json!({"message_len": s.message_len, "randomness_len": s.randomness_len, "domain_size": s.domain_size})
                };
                let rt = config.randomized_terminal();
                let zk_json = json!({
                    "oracle_randomness": config.oracle_randomness(),
                    "randomized_terminal": {"num_queries": rt.num_queries, "pow_bits": rt.pow_bits},
                    "mask_queries": config.mask_queries(),
                    "sumcheck_mask": shape(config.sumcheck_mask()),
                    "switch_masks": config.switch_masks().iter().map(|s| shape(*s)).collect::<Vec<_>>(),
                    "mask_groups": config.mask_groups().iter().map(|g| json!({"shape": shape(g.shape), "width": g.width})).collect::<Vec<_>>(),
                });
                let base_case = serde_json::to_value(config.hiding_base_case_security_report()).unwrap();
                let intermediate = serde_json::to_value(config.hiding_intermediate_source_security_reports()).unwrap();

                let pcs = Hiding::new(config, Radix2DFTSmallBatch::<F>::new(1 << fft), hiding_mmcs(), os_rng());
                let dir = p.calldata_dir.as_ref().map(|d| format!("{d}/{}_l{ell_zk}_m{mask_lir}", p.label()));
                if let Some(dir) = &dir {
                    std::fs::create_dir_all(dir).unwrap();
                }
                let mut first = None;
                let mut sizes = Vec::new();
                for i in 0..p.n {
                    // Each proof: a fresh random witness and opening point, fresh hiding randomness.
                    let mut rng = os_rng();
                    let witness = Poly::<F>::rand(&mut rng, p.k);
                    let point = Point::<EF>::rand(&mut rng, p.k);
                    let mut ch = challenger();
                    let (commitment, data) = pcs.commit(witness, &mut ch).unwrap();
                    let proof = pcs.open(data, vec![point.clone()], &mut ch).unwrap();
                    let mut vch = challenger();
                    pcs.verify(&commitment, &proof, &mut vch, vec![point]).expect("hiding proof rejected");
                    let census = Census::of(&proof);
                    sizes.push(census.bytes.len());
                    if let Some(dir) = &dir {
                        // Calldata as the workload defines it: the commitment root, then the proof.
                        let root = Census::of(&commitment).bytes;
                        assert_eq!(root.len(), 32, "the commitment is one 32-byte Merkle root");
                        let hex: String = root.iter().chain(&census.bytes).map(|b| format!("{b:02x}")).collect();
                        std::fs::write(format!("{dir}/proof_{i:03}.hex"), hex).unwrap();
                    }
                    if i == 0 {
                        first = Some((census.to_json(), postcard::to_allocvec(&proof).unwrap().len()));
                    }
                }
                let (census, postcard_bytes) = first.expect("--n is at least 1");
                json!({
                    "ell_zk": ell_zk,
                    "mask_lir": mask_lir,
                    "feasible": true,
                    "zk": zk_json,
                    "base_case_report": base_case,
                    "intermediate_reports": intermediate,
                    "census": census,
                    "postcard_bytes": postcard_bytes,
                    "calldata_bytes": sizes,
                })
            }

            pub fn run(p: &Params) -> Value {
                let mut out = json!({
                    "field": p.field, "k": p.k, "lir": p.lir, "ff": p.ff, "pow": p.pow, "profile": p.profile,
                    "salt_elems": SALT_ELEMS,
                    "ef_bits": <EF as p3_field::Field>::bits(), "ef_degree": <EF as p3_field::BasedVectorSpace<F>>::DIMENSION,
                });
                let (level, config) = match choose(p) {
                    Ok(x) => x,
                    Err(e) => {
                        out["feasible"] = json!(false);
                        out["error"] = json!(e);
                        return out;
                    }
                };
                let s = security::terms(&config, 1);
                let fft = config.max_fft_size();
                out["feasible"] = json!(true);
                out["security_level_requested"] = json!(level);
                out["plain_security"] = s.to_json();
                out["schedule"] = security::schedule_json(&config);
                out["plain"] = plain(p, config);
                out["hiding"] = json!(p.masks.iter().map(|&m| hiding(p, level, fft, m)).collect::<Vec<_>>());
                out
            }
        }
    };
}

instance!(kb5, KoalaBear, QuinticTrinomialExtensionField<KoalaBear>, SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>, 5);
instance!(kb8, KoalaBear, BinomialExtensionField<KoalaBear, 8>, SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>, 5);
instance!(gl3, Goldilocks, CubicTrinomialExtensionField<Goldilocks>, SerializingChallenger64<Goldilocks, HashChallenger<u8, Keccak256Hash, 32>>, 2);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let p = Params::parse(&args[1..]);
    let out = match p.field.as_str() {
        "kb5" => kb5::run(&p),
        "kb8" => kb8::run(&p),
        "gl3" => gl3::run(&p),
        other => panic!("unknown field {other}"),
    };
    println!("{}", serde_json::to_string(&out).unwrap());
}
