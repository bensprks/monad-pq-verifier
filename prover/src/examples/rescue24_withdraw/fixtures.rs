//! Public deterministic examples used by the exporter and differential tests.

use super::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

const BATCH_SIZE: usize = 64;

/// Fixed test recipient addresses bound into proof 0 (EOA) and proof 1 (V2 rollover pool).
pub const TEST_RECIPIENT_0: [u8; 20] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x01,
];
pub const TEST_RECIPIENT_1: [u8; 20] = [
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x22, 0x22, 0x22, 0x02,
];

/// Deterministic note witness for one deposit in the shared epoch-0 test batch.
struct TestNote {
    nn: [F; D],
    s: [F; D],
    p_new: [F; D],
    p_key: [F; D],
    v_lo: u32,
    v_hi: u32,
    w_lo: u32,
    w_hi: u32,
    label0: u32,
    recipient: [u8; 20],
}

fn test_note(c: &Consts, idx: usize) -> TestNote {
    let mut rng = StdRng::seed_from_u64(0x5232_3400 + idx as u64);
    let mut rf = || F::from_u32(rng.random_range(0..P_U32));
    let nn: [F; D] = core::array::from_fn(|_| rf());
    let s: [F; D] = core::array::from_fn(|_| rf());
    let p_new: [F; D] = core::array::from_fn(|_| rf());
    let p_key = compress24(c, &nn, &s, Domain::PublicKey.tag());
    let (v_lo, v_hi, w_lo, w_hi, label0, recipient) = if idx == 0 {
        (500_000, 2, 200_000, 1, 7, TEST_RECIPIENT_0)
    } else {
        // Exercises borrow across the 30-bit limb boundary (`v_lo < w_lo`).
        (100_000, 3, 250_000, 1, 9, TEST_RECIPIENT_1)
    };
    TestNote {
        nn,
        s,
        p_new,
        p_key,
        v_lo,
        v_hi,
        w_lo,
        w_hi,
        label0,
        recipient,
    }
}

/// Creates a deterministic public example witness. The first two spend leaves of the same batch.
pub fn withdrawal_fixture(proof_idx: usize) -> WithdrawalWitness {
    let c = consts();
    let fu = F::from_u32;

    // Precompute empty-subtree zeros matching `Rescue24L0Pool.ZEROS`.
    let mut zeros = [[F::ZERO; D]; DEPTH];
    for lvl in 1..DEPTH {
        zeros[lvl] = compress24(c, &zeros[lvl - 1], &zeros[lvl - 1], Domain::Node.tag());
    }

    let note = test_note(c, proof_idx);

    // Build the 64-leaf epoch-0 batch: leaves 0 and 1 are `test_note(0)` and `test_note(1)`,
    // leaves 2..63 are empty `(0, 0)` deposits.
    let mut leaves = [[F::ZERO; D]; BATCH_SIZE];
    let empty_leaf = compress24(c, &[F::ZERO; D], &[F::ZERO; D], Domain::Leaf.tag());
    for (idx, leaf) in leaves.iter_mut().enumerate() {
        if idx < 2 {
            let tn = test_note(c, idx);
            let m = [
                fu(tn.v_lo),
                fu(tn.v_hi),
                fu(tn.label0),
                F::ZERO,
                F::ZERO,
                F::ZERO,
                F::ZERO,
                F::ZERO,
            ];
            *leaf = compress24(c, &tn.p_key, &m, Domain::Leaf.tag());
        } else {
            *leaf = empty_leaf;
        }
    }

    let mut path_sibs = [[F::ZERO; D]; DEPTH];
    let mut path_bits = [0u32; DEPTH];
    if proof_idx < 2 {
        let mut cur_lvl = leaves.to_vec();
        let mut idx = proof_idx;
        for level in 0..6 {
            path_bits[level] = (idx & 1) as u32;
            path_sibs[level] = cur_lvl[idx ^ 1];
            cur_lvl = (0..cur_lvl.len() / 2)
                .map(|j| compress24(c, &cur_lvl[2 * j], &cur_lvl[2 * j + 1], Domain::Node.tag()))
                .collect();
            idx >>= 1;
        }
        for level in 6..DEPTH {
            path_bits[level] = 0;
            path_sibs[level] = zeros[level];
        }
    } else {
        let mut rng = StdRng::seed_from_u64(0x5232_34ff + proof_idx as u64);
        for level in 0..DEPTH {
            path_bits[level] = rng.random_range(0..2u32);
            path_sibs[level] = core::array::from_fn(|_| F::from_u32(rng.random_range(0..P_U32)));
        }
    }

    let leaf_index = path_bits
        .iter()
        .rev()
        .fold(0, |index, &bit| (index << 1) | bit);
    let amount = |lo, hi| u64::from(lo) | (u64::from(hi) << LIMB);
    WithdrawalWitness {
        nullifier: note.nn,
        secret: note.s,
        change_precommitment: note.p_new,
        label: [fu(note.label0), F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO],
        value: amount(note.v_lo, note.v_hi),
        withdraw_amount: amount(note.w_lo, note.w_hi),
        leaf_index,
        siblings: path_sibs,
        recipient: note.recipient,
    }
}

/// Builds the trace for the exporter’s deterministic fixtures.
pub fn rescue24_withdraw_trace(
    air: &Rescue24WithdrawAir,
    proof_idx: usize,
) -> (RowMajorMatrix<F>, Vec<F>) {
    let (trace, inputs) =
        withdrawal_trace(air, &withdrawal_fixture(proof_idx)).expect("valid fixture");
    (trace, inputs.to_vec())
}
