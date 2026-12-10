//! Column map, row map and periodic columns of the DKIM AIR.
//!
//! The trace is `2^14` rows of 256-row blocks. Committed block-type flags (constant within a block)
//! run `S+ H+ KS KQ^16 KM R P*`: SHA-256 of the Subject value (`S`), SHA-256 of the header string
//! with its parser (`H`), the RSA check `s < N` (`KS`), 16 squarings (`KQ`), the final
//! multiplication and the encoded-message check (`KM`), the Rescue-24 commitment and nullifier
//! (`R`), and padding (`P`). Row-range indicators within a block are committed columns whose
//! changes are pinned by sparse one-hot periodic columns.

use crate::F;
use crate::sha256::chip;
use p3_field::PrimeCharacteristicRing;

use super::parser::{NUM_CLASS_BITS, NUM_STATES};

pub const LOG_HEIGHT: usize = 14;
pub const BLOCK: usize = 256;
pub const NUM_BLOCKS: usize = (1 << LOG_HEIGHT) / BLOCK;

// ---- main columns ----------------------------------------------------------------------------

/// The SHA-256 chip occupies `0..chip::WIDTH`; X and Y signs double as range-checked bits in the
/// RSA and Rescue blocks, W/HP/HQ as the Rescue state.
pub const SHA: usize = 0;
pub const X: usize = chip::X;
pub const Y: usize = chip::Y;
pub const REG: usize = chip::REG;
/// Rescue round input `x` (24 lanes) and output `y` (24 lanes), contiguous as `Rescue24AirEval`
/// expects.
pub const RX: usize = chip::W;
pub const RY: usize = chip::W + 24;

const B: usize = chip::WIDTH;
/// Block types.
pub const FS: usize = B;
pub const FH: usize = B + 1;
pub const FR: usize = B + 2;
pub const KS: usize = B + 3;
pub const KQ: usize = B + 4;
pub const KM: usize = B + 5;
/// Squaring counter, 1..16 in `KQ` blocks.
pub const QC: usize = B + 6;
/// Last row of the Subject chain (`BND * FS * FH'`).
pub const BRK: usize = B + 7;
/// Committed SHA row selectors `on * periodic_j`.
pub const SEL: usize = B + 8;
/// Row-range indicators (same in every block).
pub const MSG: usize = B + 12; // 0..63: SHA message-word rounds
pub const LR: usize = B + 13; // 0..186: RSA limb rows
pub const EMR: usize = B + 14; // 0..162: EM limbs 186..24 (constants)
pub const DW: usize = B + 15; // 187..194: digest-word rows
pub const RA: usize = B + 16; // 0..143: Rescue rounds
pub const AD: usize = B + 17; // 8..47: address-absorbing permutations 1..5
pub const SG: usize = B + 18; // 56..143: signature-absorbing permutations 7..17
/// `FR * RA`.
pub const RG: usize = B + 19;
// Byte lane of both SHA chains.
pub const BYTE: usize = B + 20;
pub const IND: usize = B + 21;
pub const MULT: usize = IND + NUM_CLASS_BITS;
/// `MSG * (FS + FH)`.
pub const CM: usize = MULT + 1;
/// The row's byte is a message byte (held across non-message rows as "the next byte's").
pub const INM: usize = CM + 1;
/// The `0x80` padding byte has been emitted.
pub const P80: usize = CM + 2;
/// Message bytes so far, and padding bytes so far.
pub const CLEN: usize = CM + 3;
pub const NPAD: usize = CM + 4;
/// Last block of its chain.
pub const LASTB: usize = CM + 5;
/// `CM * INM`, `CM * (1 - INM) * (1 - P80)`, `CM * (1 - INM) * P80`.
pub const PB: usize = CM + 6;
pub const ENDR: usize = CM + 7;
pub const ZR: usize = CM + 8;
// Parser.
pub const STATE: usize = CM + 9;
/// `PB * Name * [colon]`.
pub const CK: usize = STATE + NUM_STATES;
/// Address byte appended this step.
pub const AA: usize = CK + 1;
/// The From colon: the address accumulators restart.
pub const AI: usize = CK + 2;
/// `PB * FH`: a header byte.
pub const PH: usize = CK + 3;
/// From, Subject seen; d=, s=, c= seen.
pub const SEEN: usize = CK + 4;
pub const ALEN: usize = SEEN + 5;
/// `c=` value check row.
pub const CC: usize = ALEN + 1;
pub const WIDTH: usize = CC + 1;

/// Rescue registers in the `R` block reuse parser state columns: the salt and the input shift
/// register.
pub const SALT: usize = STATE;
pub const INB: usize = STATE + 8;

// ---- aux (extension) columns -------------------------------------------------------------------

/// LogUp running sum (every row).
pub const A_LOG: usize = 0;
/// `S`: Subject RLC; `K`: `a(gamma)` of the step.
pub const A_SR: usize = 1;
/// From address RLC (`H` to `R`).
pub const A_AR: usize = 2;
/// `H`: token; `K`: `E` Horner (then the digest-bit RLC in `KM`); `R`: absorbed RLCs.
pub const A_T: usize = 3;
/// `H`: address power; `KS`/`KQ`: `r(gamma)`; `KM`: EM low-limb bit RLC; `R`: power.
pub const A_PW: usize = 4;
/// `H`: name inverse; `K`: `s(gamma)`.
pub const A_NI: usize = 5;
/// Signature bit RLC (`KS` to `R`).
pub const A_SB: usize = 6;
pub const AUX_WIDTH: usize = 7;

// ---- rows within a block -----------------------------------------------------------------------

pub const MSG_ROWS: usize = 64;
pub const LIMB_ROWS: usize = 187;
pub const EM_CONST_ROWS: usize = 163;
pub const DIGEST_ROW: usize = 187;
pub const RESCUE_ROWS: usize = 144;
pub const COMMIT_OUT_ROW: usize = 47;
pub const NULL_START_ROW: usize = 48;
pub const SIG_START_ROW: usize = 56;
pub const NULL_OUT_ROW: usize = 143;

// ---- periodic columns --------------------------------------------------------------------------

/// SHA chip periodic columns come first (`chip::periodic_columns` order).
pub const PER_SHA: usize = 0;
/// Byte-class table: `class_bits(i) + 2^16 * i` on row `i`.
pub const PER_TABLE: usize = chip::NUM_PERIODIC;
/// Rescue period-8 round constants `c0` (24) and `d` (24).
pub const PER_C0: usize = PER_TABLE + 1;
pub const PER_D: usize = PER_C0 + 24;
/// Period-8 one-hots at row 0 and row 7 of a permutation.
pub const PER_F0: usize = PER_D + 24;
pub const PER_L7: usize = PER_F0 + 1;
/// EM limb corrections `0x7ff - em_k` on rows `0..163` (sparse).
pub const PER_EMD: usize = PER_L7 + 1;
/// Sparse one-hots (period 256), in [`ONE_HOT_ROWS`] order.
pub const PER_E: usize = PER_EMD + 1;
pub const ONE_HOT_ROWS: [usize; 19] = [
    0, 7, 8, 47, 48, 55, 56, 62, 63, 64, 143, 144, 162, 163, 186, 187, 194, 195, 255,
];
pub const NUM_PERIODIC: usize = PER_E + ONE_HOT_ROWS.len();

pub fn one_hot(row: usize) -> usize {
    PER_E
        + ONE_HOT_ROWS
            .iter()
            .position(|&r| r == row)
            .expect("one-hot row")
}

/// `(first, last)` rows of each committed range indicator.
pub const RANGES: [(usize, usize, usize); 7] = [
    (MSG, 0, 63),
    (LR, 0, 186),
    (EMR, 0, 162),
    (DW, 187, 194),
    (RA, 0, 143),
    (AD, 8, 47),
    (SG, 56, 143),
];

pub fn in_range(col: usize, row: usize) -> bool {
    let &(_, a, b) = RANGES.iter().find(|r| r.0 == col).expect("range column");
    (a..=b).contains(&(row % BLOCK))
}

/// EM limbs `k = 0..187` of `00 01 FF.. 00 || DigestInfo(SHA-256) || digest` with a zero digest.
pub fn em_limbs() -> Vec<u32> {
    let mut em = vec![0xffu8; 256];
    em[0] = 0;
    em[1] = 1;
    let info: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    em[204] = 0;
    em[205..224].copy_from_slice(&info);
    em[224..].fill(0);
    super::rsa::limbs_of_be(&em)
}

pub fn periodic_columns() -> Vec<Vec<F>> {
    let mut cols = chip::periodic_columns();
    cols.push(
        (0..BLOCK)
            .map(|i| F::from_u32(super::parser::class_bits(i as u8) + (1 << 16) * i as u32))
            .collect(),
    );
    let c = crate::rescue24::consts();
    for a in 0..24 {
        cols.push((0..8).map(|r| c.rc[2 * r][a]).collect());
    }
    for a in 0..24 {
        cols.push((0..8).map(|r| c.d[r][a]).collect());
    }
    cols.push((0..8).map(|r| F::from_bool(r == 0)).collect());
    cols.push((0..8).map(|r| F::from_bool(r == 7)).collect());
    let em = em_limbs();
    cols.push(
        (0..BLOCK)
            .map(|j| {
                if j < EM_CONST_ROWS {
                    F::from_u32(0x7ff - em[LIMB_ROWS - 1 - j])
                } else {
                    F::ZERO
                }
            })
            .collect(),
    );
    for &r in &ONE_HOT_ROWS {
        cols.push((0..BLOCK).map(|j| F::from_bool(j == r)).collect());
    }
    assert_eq!(cols.len(), NUM_PERIODIC);
    cols
}
