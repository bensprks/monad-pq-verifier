//! A synthetic AIR of a chosen shape, for prover time and memory benchmarks.
//!
//! It has an application statement's shape (rows, main columns, aux extension columns and the
//! number of quotient chunks) and none of its meaning: each main column steps as
//! `x'_j = x_j^d + x_{j+1}` from a seeded random first row, and each aux column accumulates
//! `a'_k = a_k + gamma - x_k` from zero. Prover cost depends on the shape, not on what the
//! constraints say, so a DKIM-sized instance (2^14 rows, ~217 columns, 7 aux columns, 8 quotient
//! chunks) measures the commitment and opening path a DKIM proof takes.

use p3_air::{Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;
use serde_json::Value;

use crate::aux_stark::{AuxAir, AuxProof};
use crate::stark_wire::{StarkConfig, encode_stark_proof_bytes};
use crate::stream::{Streaming, stream_config, to_stock_proof};
use crate::{Challenger, EF, F, FriConfig, build_pcs, hex_bytes};

/// Shape of a [`SyntheticAir`].
#[derive(Clone, Copy, Debug)]
pub struct SyntheticAir {
    /// Main columns.
    pub width: usize,
    /// Aux extension-field columns (0: no aux phase).
    pub aux_width: usize,
    /// Degree of the transition constraints (sets the number of quotient chunks).
    pub degree: u64,
}

impl SyntheticAir {
    /// `2^log_height` rows from `seed`.
    pub fn trace(&self, log_height: usize, seed: u64) -> RowMajorMatrix<F> {
        let (n, w) = (1usize << log_height, self.width);
        let mut rng = StdRng::seed_from_u64(seed);
        let mut values = F::zero_vec(n * w);
        for v in &mut values[..w] {
            *v = rng.random();
        }
        for i in 1..n {
            let (prev, cur) = values[(i - 1) * w..(i + 1) * w].split_at_mut(w);
            for j in 0..w {
                cur[j] = prev[j].exp_u64(self.degree) + prev[(j + 1) % w];
            }
        }
        RowMajorMatrix::new(values, w)
    }
}

impl BaseAir<F> for SyntheticAir {
    fn width(&self) -> usize {
        self.width
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..self.width).collect()
    }
}

impl AuxAir<F, EF> for SyntheticAir {
    fn num_aux_challenges(&self) -> usize {
        usize::from(self.aux_width > 0)
    }

    fn aux_width(&self) -> usize {
        self.aux_width
    }

    fn generate_aux_trace(
        &self,
        main: &RowMajorMatrix<F>,
        _: &[F],
        challenges: &[EF],
    ) -> RowMajorMatrix<EF> {
        let gamma = challenges[0];
        let (w, a) = (self.width, self.aux_width);
        let n = main.values.len() / w;
        let mut values = EF::zero_vec(n * a);
        for i in 1..n {
            for k in 0..a {
                values[i * a + k] =
                    values[(i - 1) * a + k] + gamma - main.values[(i - 1) * w + k % w];
            }
        }
        RowMajorMatrix::new(values, a)
    }
}

impl<AB: PermutationAirBuilder<F = F>> Air<AB> for SyntheticAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let w = self.width;
        for j in 0..w {
            let step = local[j].exp_u64(self.degree) + local[(j + 1) % w].clone();
            builder
                .when_transition()
                .assert_zero(next[j].clone() - step);
        }
        if self.aux_width == 0 {
            return;
        }
        let gamma: AB::ExprEF = builder.permutation_randomness()[0].into();
        let perm = builder.permutation();
        let cur: Vec<AB::ExprEF> = perm.current_slice().iter().map(|&v| v.into()).collect();
        let nxt: Vec<AB::ExprEF> = perm.next_slice().iter().map(|&v| v.into()).collect();
        for k in 0..self.aux_width {
            builder.when_first_row().assert_zero_ext(cur[k].clone());
            let x: AB::ExprEF = local[k % w].clone().into();
            builder
                .when_transition()
                .assert_zero_ext(nxt[k].clone() - cur[k].clone() - gamma.clone() + x);
        }
    }
}

/// Which prover a [`Bench`] runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchProver {
    Stock,
    Stream(Streaming),
}

/// One benchmark job: a [`SyntheticAir`] instance, a FRI configuration and a prover. Both provers
/// draw their randomness from `seed` and produce the same proof.
pub struct Bench {
    pub air: SyntheticAir,
    pub log_height: usize,
    pub fri: FriConfig,
    pub ood_pow_bits: usize,
    pub seed: u64,
    pub prover: BenchProver,
}

impl Bench {
    /// A job from JSON: `log_height`, `width`, `aux_width`, `degree`, `log_blowup`, `queries`,
    /// `query_pow`, `side_pow` (batching and OOD grinding), `commit_pow`, and optionally
    /// `log_final_poly_len` (3), `max_log_arity` (3), `seed` (1), `prover` (`"stock"` or
    /// `"stream"`, the default), `log_block` and `keep_level` (streaming settings).
    pub fn from_json(job: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(job).map_err(|e| e.to_string())?;
        let get = |k: &str, default: Option<u64>| -> Result<usize, String> {
            match v.get(k) {
                Some(x) => x
                    .as_u64()
                    .map(|x| x as usize)
                    .ok_or(format!("`{k}` is not an integer")),
                None => default.map(|d| d as usize).ok_or(format!("missing `{k}`")),
            }
        };
        let streaming = Streaming {
            log_block: v
                .get("log_block")
                .and_then(Value::as_u64)
                .map(|x| x as usize),
            keep_level: get("keep_level", Some(Streaming::default().keep_level as u64))?,
        };
        let prover = match v.get("prover").and_then(Value::as_str).unwrap_or("stream") {
            "stock" => BenchProver::Stock,
            "stream" => BenchProver::Stream(streaming),
            p => return Err(format!("unknown prover `{p}`")),
        };
        let side_pow = get("side_pow", None)?;
        Ok(Self {
            air: SyntheticAir {
                width: get("width", None)?,
                aux_width: get("aux_width", None)?,
                degree: get("degree", None)? as u64,
            },
            log_height: get("log_height", None)?,
            fri: FriConfig {
                log_blowup: get("log_blowup", None)?,
                log_final_poly_len: get("log_final_poly_len", Some(3))?,
                max_log_arity: get("max_log_arity", Some(3))?,
                num_queries: get("queries", None)?,
                batch_pow_bits: side_pow,
                commit_pow_bits: get("commit_pow", None)?,
                query_pow_bits: get("query_pow", None)?,
            },
            ood_pow_bits: side_pow,
            seed: get("seed", Some(1))? as u64,
            prover,
        })
    }

    pub fn trace(&self) -> RowMajorMatrix<F> {
        self.air.trace(self.log_height, self.seed)
    }

    fn stock_config(&self) -> StarkConfig {
        let (pcs, _) = build_pcs(&mut StdRng::seed_from_u64(self.seed), &self.fri);
        StarkConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
            .with_ood_proof_of_work_bits(self.ood_pow_bits)
    }

    /// Proves `trace` with the job's prover; the proof is in the stock PCS's types either way.
    pub fn prove(&self, trace: RowMajorMatrix<F>) -> AuxProof<StarkConfig> {
        match self.prover {
            BenchProver::Stock => {
                crate::aux_stark::prove(&self.stock_config(), &self.air, trace, &[]).expect("prove")
            }
            BenchProver::Stream(s) => {
                let mut rng = StdRng::seed_from_u64(self.seed);
                let config = stream_config(&mut rng, &self.fri, s, self.ood_pow_bits);
                to_stock_proof(
                    crate::aux_stark::prove(&config, &self.air, trace, &[]).expect("prove"),
                )
            }
        }
    }

    /// Verifies with the stock verifier.
    pub fn verify(&self, proof: &AuxProof<StarkConfig>) -> bool {
        crate::aux_stark::verify(&self.stock_config(), &self.air, proof, &[]).is_ok()
    }

    /// The proof in `UniStarkVerifier`'s calldata encoding.
    pub fn encode(&self, proof: &AuxProof<StarkConfig>) -> Vec<u8> {
        let rounds = proof.opening_proof.1.commit_phase_commits.len();
        encode_stark_proof_bytes(proof, self.fri.num_queries, rounds)
    }
}

/// Keccak-256 of `bytes`, as `0x`-prefixed hex.
pub fn keccak_hex(bytes: &[u8]) -> String {
    hex_bytes(&Keccak256Hash {}.hash_iter(bytes.iter().copied()))
}
