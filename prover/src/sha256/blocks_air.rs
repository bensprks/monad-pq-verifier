//! Standalone test AIR for the SHA-256 chip. It compresses the active blocks (at least the first;
//! once inactive, a block's successors are too, and inactive blocks leave the chaining value
//! unchanged) from the IV, and exposes the final chaining value as 16 public 16-bit limbs (word
//! `H0` high limb first, i.e. the digest's bytes in order, two at a time).
//!
//! The blocks are witness data: the AIR does not check their padding, the length field or the
//! number of active blocks, so the public value is `SHA-256(m)` only for a host that enforces those
//! (`docs/SHA256.md`, host obligations). The exporter's `--blocks k` pads a demo message to `k`
//! blocks.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use super::chip::{self, HP, HQ, ROWS_PER_BLOCK, Selectors, WIDTH};
use super::{Block, IV, hash_blocks, pad};
use crate::F;

/// Number of public values: the digest as 16 limbs.
pub const NUM_PUBLIC: usize = 16;

/// Width of each public limb. The chip pins the digest's final words only modulo `2^32` (their
/// limbs are added, never decomposed), so a verifier must reject public limbs `>= 2^16`. The
/// exported verifier does ([`crate::codegen::EmitParams::public_value_bits`]).
pub const PUBLIC_VALUE_BITS: u32 = 16;

/// `H_in` FIFO column of digest word `k`.
fn digest_col(k: usize) -> usize {
    if k < 4 {
        HP + 2 * (3 - k)
    } else {
        HQ + 2 * (7 - k)
    }
}

pub struct Sha256BlocksAir {
    periodic: Vec<Vec<F>>,
}

impl Sha256BlocksAir {
    pub fn new() -> Self {
        Self {
            periodic: chip::periodic_columns(),
        }
    }
}

impl Default for Sha256BlocksAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<F> for Sha256BlocksAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl crate::aux_stark::AuxAir<F, crate::EF> for Sha256BlocksAir {}

impl<AB: AirBuilder<F = F>> Air<AB> for Sha256BlocksAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis: [AB::Expr; NUM_PUBLIC] = {
            let p = builder.public_values();
            core::array::from_fn(|i| p[i].into())
        };
        let per: [AB::Expr; chip::NUM_PERIODIC] = {
            let p = builder.periodic_values();
            core::array::from_fn(|i| p[i].into())
        };
        chip::eval(builder, local, next, &Selectors::from_periodic(&per));

        let iv = chip::iv_fifo();
        let mut first = builder.when_first_row();
        for (k, &w) in iv.iter().enumerate() {
            first.assert_eq(local[HP + 2 * k], AB::Expr::from_u32(w & 0xffff));
            first.assert_eq(local[HP + 2 * k + 1], AB::Expr::from_u32(w >> 16));
        }
        first.assert_one(local[chip::ACT]);

        let mut last = builder.when_last_row();
        for k in 0..8 {
            let col = digest_col(k);
            last.assert_eq(local[col + 1], pis[2 * k].clone());
            last.assert_eq(local[col], pis[2 * k + 1].clone());
        }
    }
}

/// Digest words as the AIR's public values.
pub fn digest_public_values(h: [u32; 8]) -> Vec<F> {
    h.iter()
        .flat_map(|&w| [F::from_u32(w >> 16), F::from_u32(w & 0xffff)])
        .collect()
}

/// Trace of `2^log_height` rows hashing `blocks` from the IV, and its public values.
pub fn sha256_blocks_trace(log_height: usize, blocks: &[Block]) -> (RowMajorMatrix<F>, Vec<F>) {
    let n = 1usize << log_height;
    assert!(
        n.is_multiple_of(ROWS_PER_BLOCK),
        "trace must hold whole blocks"
    );
    let total = n / ROWS_PER_BLOCK;
    assert!(
        !blocks.is_empty() && blocks.len() <= total,
        "need 1..={total} blocks"
    );
    let mut values = Vec::with_capacity(n * WIDTH);
    let mut h = IV;
    for b in 0..total {
        h = match blocks.get(b) {
            Some(block) => chip::block_rows(&mut values, h, block, true),
            None => chip::block_rows(&mut values, h, &[0; 16], false),
        };
    }
    assert_eq!(h, hash_blocks(blocks));
    (RowMajorMatrix::new(values, WIDTH), digest_public_values(h))
}

/// Deterministic message whose padding is exactly `k` blocks (`64k - 9` bytes from an xorshift
/// stream seeded by `seed`), for fixtures and benchmarks.
pub fn demo_blocks(k: usize, seed: u64) -> Vec<Block> {
    assert!(k > 0);
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    let msg: Vec<u8> = (0..64 * k - 9)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let blocks = pad(&msg);
    assert_eq!(blocks.len(), k);
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::periodic_coefficients;
    use crate::sha256::{NIST_VECTORS, chip::periodic_columns, sha256};
    use p3_air::{AirLayout, capture_symbolic_constraints, check_constraints};
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    fn digest_bytes(pis: &[F]) -> Vec<u8> {
        pis.iter()
            .flat_map(|v| (v.as_canonical_u32() as u16).to_be_bytes())
            .collect()
    }

    #[test]
    fn nist_vectors_satisfy_the_air() {
        let air = Sha256BlocksAir::new();
        for (msg, _) in NIST_VECTORS {
            let blocks = pad(msg);
            let (trace, pis) = sha256_blocks_trace(9, &blocks);
            assert_eq!(digest_bytes(&pis), sha256(msg));
            check_constraints(&air, &trace, &pis);
        }
    }

    #[test]
    fn full_trace_without_inactive_blocks() {
        let air = Sha256BlocksAir::new();
        let blocks = demo_blocks(4, 7);
        let (trace, pis) = sha256_blocks_trace(10, &blocks);
        check_constraints(&air, &trace, &pis);
    }

    /// The chip adds the final words into the `H_in` FIFO without decomposing them, so a prover
    /// may take one more carry and publish `H0` as `(hi + 1, lo - 2^16)`: the same word mod `2^32`
    /// in non-canonical limbs. The AIR accepts it; the exported verifier rejects any public limb
    /// `>= 2^PUBLIC_VALUE_BITS` (`test/stark/Sha256PublicValues.t.sol`).
    #[test]
    fn air_admits_a_non_canonical_digest_limb() {
        let air = Sha256BlocksAir::new();
        let (trace, mut pis) = sha256_blocks_trace(8, &pad(b"abc"));
        let mut values = trace.values.clone();
        // R2 of round 63 pushes H0 onto the back of the P FIFO; R3 (the last row) holds it.
        let (r2, r3) = (254 * WIDTH, 255 * WIDTH);
        values[r2 + chip::CARRY] += F::ONE;
        values[r3 + HP + 6] -= F::from_u32(1 << 16);
        values[r3 + HP + 7] += F::ONE;
        pis[0] += F::ONE;
        pis[1] -= F::from_u32(1 << 16);
        check_constraints(&air, &RowMajorMatrix::new(values, WIDTH), &pis);
        let h0: Vec<u32> = pis[..2].iter().map(|v| v.as_canonical_u32()).collect();
        assert_eq!(h0, [47737, 2130646720]);
        // Read as small signed integers, the limbs still encode SHA-256("abc")'s first word.
        let lo = i64::from(h0[1]) - i64::from(F::ORDER_U32);
        assert_eq!(i64::from(h0[0]) * (1 << 16) + lo, 0xba78_16bf);
        assert!(h0[1] >> PUBLIC_VALUE_BITS != 0);
    }

    #[test]
    #[should_panic]
    fn rejects_a_wrong_digest() {
        let air = Sha256BlocksAir::new();
        let (trace, mut pis) = sha256_blocks_trace(9, &pad(b"abc"));
        pis[15] += F::ONE;
        check_constraints(&air, &trace, &pis);
    }

    #[test]
    #[should_panic]
    fn rejects_a_flipped_round_bit() {
        let air = Sha256BlocksAir::new();
        let (trace, pis) = sha256_blocks_trace(9, &pad(b"abc"));
        let mut values = trace.values.clone();
        // R1 of round 5: flip one bit of `a` (and the register it links to stays put).
        let row = 4 * 5 + 1;
        values[row * WIDTH + chip::X + 3] = -values[row * WIDTH + chip::X + 3];
        check_constraints(&air, &RowMajorMatrix::new(values, trace.width()), &pis);
    }

    #[test]
    fn round_columns_have_degree_63() {
        for col in &periodic_columns()[chip::PER_K_LO..] {
            let coeffs = periodic_coefficients(col);
            assert!(coeffs[64..].iter().all(|c| *c == F::ZERO));
        }
    }

    /// Degree 4 is the largest that keeps 8 quotient chunks under the hiding PCS.
    #[test]
    fn max_constraint_degree_is_4() {
        let air = Sha256BlocksAir::new();
        let periods: Vec<usize> = air.periodic_columns().iter().map(Vec::len).collect();
        let symbolic =
            capture_symbolic_constraints::<F, F>(AirLayout::from_air::<F>(&air), |b| air.eval(b));
        for log_n in [9, 14, 20] {
            assert_eq!(symbolic.max_constraint_degree(1 << log_n, &periods), 4);
        }
    }
}

/// A host AIR with a SHA phase followed by rows the chip must not constrain, as a composition test:
/// committed selectors `sel[j] = on * periodic_j` and `Selectors::on = Some(on)`.
#[cfg(test)]
mod phased_host {
    use super::*;
    use crate::sha256::chip::{
        PER_FIN, PER_K_HI, PER_K_LO, PER_LAST, PER_SEL0, REG, periodic_columns,
    };
    use p3_air::{AirLayout, capture_symbolic_constraints, check_constraints};

    const ON: usize = WIDTH;
    const SEL: usize = WIDTH + 1;
    const HOST_WIDTH: usize = WIDTH + 5;

    struct PhasedHost {
        periodic: Vec<Vec<F>>,
    }

    impl BaseAir<F> for PhasedHost {
        fn width(&self) -> usize {
            HOST_WIDTH
        }
        fn num_periodic_columns(&self) -> usize {
            self.periodic.len()
        }
        fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
            Cow::Borrowed(&self.periodic)
        }
    }

    impl<AB: AirBuilder<F = F>> Air<AB> for PhasedHost {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let local = main.current_slice();
            let next = main.next_slice();
            let per: [AB::Expr; chip::NUM_PERIODIC] = {
                let p = builder.periodic_values();
                core::array::from_fn(|i| p[i].into())
            };
            let on: AB::Expr = local[ON].into();
            builder.assert_bool(on.clone());
            let row_sel = Selectors::from_periodic(&per).sel;
            for (j, p) in row_sel.into_iter().enumerate() {
                builder.assert_eq(local[SEL + j], on.clone() * p);
            }
            let s = Selectors {
                sel: core::array::from_fn(|j| local[SEL + j].into()),
                k_lo: per[PER_K_LO].clone(),
                k_hi: per[PER_K_HI].clone(),
                fin: per[PER_FIN].clone(),
                last: per[PER_LAST].clone(),
                on: Some(on),
            };
            chip::eval(builder, local, next, &s);

            // Nothing wraps into the first SHA row, so the host pins its state.
            let iv = chip::iv_fifo();
            let mut first = builder.when_first_row();
            for (k, &w) in iv.iter().enumerate() {
                first.assert_eq(local[HP + 2 * k], AB::Expr::from_u32(w & 0xffff));
                first.assert_eq(local[HP + 2 * k + 1], AB::Expr::from_u32(w >> 16));
            }
            for k in 0..8 {
                let reg = REG + 2 * k;
                let fifo = if k < 4 {
                    HP + 6 - 2 * k
                } else {
                    HQ + 6 - 2 * (k - 4)
                };
                first.assert_eq(local[reg], local[fifo]);
                first.assert_eq(local[reg + 1], local[fifo + 1]);
            }
            first.assert_one(local[chip::ACT]);
        }
    }

    /// Two SHA blocks, then 512 rows of junk in every chip column (signs stay ±1, carries in
    /// `[0, 3]`, `act` boolean); the first junk row carries the digest, as the boundary requires.
    fn host_trace() -> (RowMajorMatrix<F>, [u32; 8]) {
        let blocks = demo_blocks(2, 3);
        let (sha, _) = sha256_blocks_trace(9, &blocks);
        let sel = &periodic_columns()[PER_SEL0..PER_SEL0 + 3];
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut values = Vec::with_capacity(1024 * HOST_WIDTH);
        for i in 0..1024 {
            if i < 512 {
                values.extend_from_slice(&sha.values[i * WIDTH..(i + 1) * WIDTH]);
                let p: [F; 3] = core::array::from_fn(|j| sel[j][i % 4]);
                values.extend([F::ONE, p[0], p[1], p[2], F::ONE - p[0] - p[1] - p[2]]);
                continue;
            }
            let mut row = vec![F::ZERO; HOST_WIDTH];
            for (c, v) in row.iter_mut().enumerate().take(WIDTH) {
                *v = match c {
                    0..64 => {
                        if rnd() & 1 == 1 {
                            F::NEG_ONE
                        } else {
                            F::ONE
                        }
                    }
                    chip::CARRY..chip::ACT => F::from_u64(rnd() & 3),
                    chip::ACT => F::from_u64(rnd() & 1),
                    _ => F::from_u64(rnd() % (1 << 31)),
                };
            }
            values.extend(row);
        }
        // Row 512: the FIFO holds on from row 511 and A..H reset to it (`bb` = 1 at row 511).
        let (r511, r512) = (511 * HOST_WIDTH, 512 * HOST_WIDTH);
        for c in HP..HQ + 8 {
            values[r512 + c] = values[r511 + c];
        }
        for k in 0..8 {
            let fifo = if k < 4 {
                HP + 6 - 2 * k
            } else {
                HQ + 6 - 2 * (k - 4)
            };
            for h in 0..2 {
                values[r512 + REG + 2 * k + h] = values[r512 + fifo + h];
            }
        }
        (
            RowMajorMatrix::new(values, HOST_WIDTH),
            hash_blocks(&blocks),
        )
    }

    #[test]
    fn chip_composes_with_a_phase_flag() {
        let air = PhasedHost {
            periodic: periodic_columns(),
        };
        let (trace, digest) = host_trace();
        check_constraints(&air, &trace, &[]);
        let row = &trace.values[512 * HOST_WIDTH..];
        let fifo = chip::fifo_words(digest);
        for (k, &w) in fifo.iter().enumerate() {
            assert_eq!(row[HP + 2 * k], F::from_u32(w & 0xffff));
            assert_eq!(row[HP + 2 * k + 1], F::from_u32(w >> 16));
        }

        let periods: Vec<usize> = air.periodic_columns().iter().map(Vec::len).collect();
        let symbolic =
            capture_symbolic_constraints::<F, F>(AirLayout::from_air::<F>(&air), |b| air.eval(b));
        assert_eq!(symbolic.max_constraint_degree(1 << 10, &periods), 4);
    }

    #[test]
    #[should_panic]
    fn phased_chip_still_rejects_a_flipped_round_bit() {
        let air = PhasedHost {
            periodic: periodic_columns(),
        };
        let (mut trace, _) = host_trace();
        let at = (4 * 70 + 1) * HOST_WIDTH + chip::X + 9;
        trace.values[at] = -trace.values[at];
        check_constraints(&air, &trace, &[]);
    }
}
