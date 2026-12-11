//! Streaming LDE commitments: [`MyPcs`](crate::MyPcs)'s proofs, byte for byte, in a fraction of
//! the memory.
//!
//! The stock `HidingFriPcs` computes each committed matrix's low-degree extension (LDE) in full,
//! keeps it, its salts and every Merkle digest layer for the rest of the proof, and during the
//! opening allocates one more extension-field vector of LDE height per opening point. At blowup
//! `2^b` the LDE is `2^b` times the randomized trace, so these dominate the prover's memory.
//!
//! [`StreamHidingFriPcs`] keeps only what determines the LDE, the polynomials' coefficients, and
//! recomputes the LDE in blocks whenever it is needed:
//!
//! - **Commit.** The bit-reversed LDE of height `N` splits into blocks of `B` consecutive leaves,
//!   and block `t` holds the evaluations on the coset `ω_N^{rev(tB)}·⟨ω_B⟩` in bit-reversed
//!   order: one size-`B` coset DFT. Each block's leaves are salted and hashed into its subtree
//!   as soon as it is computed, and then dropped.
//! - **Salts.** The salts come from the same ChaCha12 keystream as the stock tree's (`StdRng`
//!   is `ChaCha12Rng`), drawn in the same order. Only the keystream position at each block's
//!   start is kept, and a block's salts are regenerated from it.
//! - **Digests.** Digest layers below `keep_level` are dropped. Opening a leaf recomputes its
//!   group of `2^keep_level` leaves (a coset of a subgroup of that order) and their subtree.
//! - **Opening.** The values at the out-of-domain point come from the coefficients, and the
//!   batched FRI input `Σ α^i (p_i(z) − p_i(x))/(z − x)` is accumulated block by block. Plonky3's
//!   own FRI prover (`p3_fri::prover::prove_fri`) then runs unchanged.
//! - **Merged quotient.** The aux-STARK's quotient matrix `[Q'_0 | .. | Q'_{k-1} | R | random]`
//!   (`aux_stark` module docs) is committed from its coefficients. The stock prover also builds,
//!   and discards, a tree over `R` alone; here only that tree's salts are drawn, so the keystream
//!   stays in step, and nothing is hashed.
//!
//! Every value is an exact field element and every random draw is the stock prover's, in the same
//! order, so the proof is the stock prover's byte for byte (`tests.rs`, and CI regenerates the
//! committed fixtures with `monad-pq-stark --stream`). Streamed proofs are verified with the stock
//! PCS after [`to_stock_proof`].
//!
//! Ported from Experiment 15 (`research-archive-exp15`) to this crate's byte-oriented Keccak-256
//! tree, with the merged quotient commitment added.

mod hiding;
mod mmcs;
mod pcs;

pub use hiding::{StreamHidingData, StreamHidingFriPcs};
pub use mmcs::{StreamData, StreamMmcs};
pub use pcs::{StreamFriPcs, StreamFriProof};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{Field, PrimeCharacteristicRing, TwoAdicField};
use p3_fri::{BatchMultiOpening, FriParameters, FriProof};
use p3_keccak::Keccak256Hash;
use p3_matrix::Matrix;
use p3_matrix::bitrev::BitReversibleMatrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_util::reverse_bits_len;
use rand::RngExt;
use rand::rngs::StdRng;

use crate::aux_stark::AuxProof;
use crate::stark_wire::StarkConfig;
use crate::{
    ChallengeMmcs, Challenger, Dft, EF, F, FriConfig, PcsProof, RANDOM_CODEWORDS, ValMmcs,
};

/// How much a streaming tree keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Streaming {
    /// log2 of the leaves computed at once; `None` is the polynomial's own length (one coset).
    pub log_block: Option<usize>,
    /// Lowest digest level kept (0 = leaf digests). Lower levels are recomputed when opening.
    pub keep_level: usize,
}

impl Default for Streaming {
    /// Experiment 15's measured best: one coset per block, digests from level 6 up.
    fn default() -> Self {
        Self {
            log_block: None,
            keep_level: 6,
        }
    }
}

/// [`StarkConfig`] with the streaming PCS.
pub type StreamConfig = p3_uni_stark::StarkConfig<StreamHidingFriPcs, EF, Challenger>;

/// [`crate::build_pcs`] with the streaming PCS: the same seeds drawn from `rng` in the same order
/// (input-MMCS salts, FRI-MMCS salts, PCS masks), so both produce the same proofs.
pub fn build_stream_pcs(
    rng: &mut StdRng,
    c: &FriConfig,
    streaming: Streaming,
) -> (StreamHidingFriPcs, FriParameters<ChallengeMmcs>) {
    let mut seed = || {
        let mut s = [0u8; 32];
        rng.fill(&mut s);
        s
    };
    let input_seed = seed();
    let fri_seed = seed();
    let pcs_seed = seed();
    let fri_params = FriParameters {
        log_blowup: c.log_blowup,
        log_final_poly_len: c.log_final_poly_len,
        max_log_arity: c.max_log_arity,
        num_queries: c.num_queries,
        batch_proof_of_work_bits: c.batch_pow_bits,
        commit_proof_of_work_bits: c.commit_pow_bits,
        query_proof_of_work_bits: c.query_pow_bits,
        mmcs: ChallengeMmcs::new(mmcs::stock_mmcs(fri_seed)),
    };
    let inner = StreamFriPcs::new(StreamMmcs::new(input_seed, streaming), fri_params.clone());
    (
        StreamHidingFriPcs::new(inner, RANDOM_CODEWORDS, pcs_seed),
        fri_params,
    )
}

/// The streaming counterpart of the config `stark_gen` builds from `rng`.
pub fn stream_config(
    rng: &mut StdRng,
    c: &FriConfig,
    streaming: Streaming,
    ood_pow_bits: usize,
) -> StreamConfig {
    let (pcs, _) = build_stream_pcs(rng, c, streaming);
    StreamConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
        .with_ood_proof_of_work_bits(ood_pow_bits)
}

/// The same proof under the stock PCS's types (the input MMCS type parameter is the only
/// difference), for [`crate::stark_wire`] and [`crate::aux_stark::verify`].
pub fn to_stock_proof(proof: AuxProof<StreamConfig>) -> AuxProof<StarkConfig> {
    let (opened_random, fri) = proof.opening_proof;
    let FriProof {
        batch_pow_witness,
        commit_phase_commits,
        commit_pow_witnesses,
        input_openings,
        commit_phase_openings,
        final_poly,
        query_pow_witness,
    } = fri;
    let input_openings = input_openings
        .into_iter()
        .map(|o| BatchMultiOpening::<F, ValMmcs> {
            opened_values: o.opened_values,
            opening_proof: o.opening_proof,
        })
        .collect();
    let opening_proof: PcsProof = (
        opened_random,
        FriProof {
            batch_pow_witness,
            commit_phase_commits,
            commit_pow_witnesses,
            input_openings,
            commit_phase_openings,
            final_poly,
            query_pow_witness,
        },
    );
    AuxProof {
        commitments: proof.commitments,
        opened_values: proof.opened_values,
        opening_proof,
        degree_bits: proof.degree_bits,
        ood_pow_witness: proof.ood_pow_witness,
    }
}

/// `ω_N^{rev(i)}`: the point of leaf `i` of a bit-reversed LDE of height `2^log_height`,
/// before the coset shift `g` (which the coefficients carry).
pub(crate) fn leaf_point(log_height: usize, i: usize) -> F {
    F::two_adic_generator(log_height).exp_u64(reverse_bits_len(i, log_height) as u64)
}

/// Evaluations of the columns of `coeffs` (coefficients, low degree first) on `shift·⟨ω⟩`,
/// `|⟨ω⟩| = 2^log_size`, in natural order or bit-reversed.
///
/// With more coefficients than points, coefficients are first folded modulo `X^size − shift^size`.
pub(crate) fn coset_eval(
    dft: &Dft,
    coeffs: &RowMajorMatrix<F>,
    shift: F,
    log_size: usize,
    bitrev: bool,
) -> RowMajorMatrix<F> {
    let size = 1usize << log_size;
    let w = coeffs.width();
    let n = coeffs.height();
    let mut buf = F::zero_vec(size * w);
    if n <= size {
        buf[..n * w].copy_from_slice(&coeffs.values);
    } else {
        let step = shift.exp_power_of_2(log_size);
        let mut factor = F::ONE;
        for chunk in coeffs.values.chunks(size * w) {
            for (d, &c) in buf.iter_mut().zip(chunk) {
                *d += c * factor;
            }
            factor *= step;
        }
    }
    let mat = RowMajorMatrix::new(buf, w);
    if size == 1 {
        return mat;
    }
    let evals = dft.coset_dft_batch(mat, shift);
    if bitrev {
        // The DFT computes in bit-reversed order, so this takes its buffer without a copy.
        evals.bit_reverse_rows()
    } else {
        evals.to_row_major_matrix()
    }
}

/// Coefficients `c'` with `c'(ω_N^k) = P(g·ω_N^k)`, where `P` interpolates `evals` on
/// `domain_shift·H`: the polynomial whose subgroup DFT is the stock LDE over `gK`.
pub(crate) fn coset_coefficients(
    dft: &Dft,
    evals: RowMajorMatrix<F>,
    domain_shift: F,
) -> RowMajorMatrix<F> {
    dft.coset_idft_batch(evals, domain_shift * F::GENERATOR.inverse())
}

#[cfg(test)]
mod tests;
