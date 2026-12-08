//! Streaming LDE commitments for Plonky3's FRI PCS.
//!
//! The stock `TwoAdicFriPcs` computes each committed matrix's low-degree extension (LDE) in full,
//! keeps it, its salts and every Merkle digest layer for the rest of the proof, and during
//! the opening allocates one more extension-field vector of LDE height per opening point. At
//! blowup `2^b` the LDE is `2^b` times the trace, so these dominate the prover's memory.
//!
//! This module keeps only what determines the LDE, the polynomials' coefficients, and recomputes
//! the LDE in blocks whenever it is needed:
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
//!   own FRI prover (`p3_fri::prover::prove_fri`) then runs unchanged, opening the input trees
//!   through [`StreamMmcs`].
//!
//! Every value is an exact field element, so the proof is the stock prover's byte for byte
//! given the same randomness; `tests/differential.rs` checks it.

mod hiding;
mod mmcs;
mod pcs;

pub use hiding::StreamHidingFriPcs;
pub use mmcs::{StreamData, StreamMmcs};
pub use pcs::StreamFriPcs;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{Field, PrimeCharacteristicRing, TwoAdicField};
use p3_matrix::Matrix;
use p3_matrix::bitrev::BitReversibleMatrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_util::reverse_bits_len;

use crate::config::{Dft, F};

/// How much a streaming tree keeps.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct Streaming {
    /// log2 of the leaves computed at once; `None` is the polynomial's own length.
    pub log_block: Option<usize>,
    /// Lowest digest level kept (0 = leaf digests). Lower levels are recomputed when opening.
    pub keep_level: usize,
}

impl Default for Streaming {
    fn default() -> Self {
        Self {
            log_block: None,
            keep_level: 6,
        }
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
        evals.bit_reverse_rows().to_row_major_matrix()
    } else {
        evals.to_row_major_matrix()
    }
}

/// Coefficients `c'` with `c'(ω_N^k) = P(g·ω_N^k)`, where `P` interpolates `evals` on `domain_shift·H`:
/// the polynomial whose subgroup DFT is the stock LDE over `gK`.
pub(crate) fn coset_coefficients(
    dft: &Dft,
    evals: RowMajorMatrix<F>,
    domain_shift: F,
) -> RowMajorMatrix<F> {
    dft.coset_idft_batch(evals, domain_shift * F::GENERATOR.inverse())
}
