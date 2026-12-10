//! Main-trace generation from a DKIM-signed header string.

use num_bigint::BigUint;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use super::layout::*;
use super::parser::{self, State};
use super::public;
use super::rsa::{self, CARRY_OFFSET, LIMBS, MODULUS_BYTES};
use super::{TAG_COMMIT_ABSORB, TAG_COMMIT_LEN, TAG_NULLIFIER_ABSORB, TAG_NULLIFIER_INIT};
use crate::F;
use crate::rescue24::{self, DomainTag};
use crate::sha256::{self, chip};

/// Private witness and the public modulus of one statement instance.
#[derive(Clone, Debug)]
pub struct DkimInput {
    /// Relaxed-canonical signed headers followed by the `DKIM-Signature` field with an empty `b=`,
    /// no final CRLF (the SHA-256 preimage of the signature).
    pub header: Vec<u8>,
    pub signature: [u8; MODULUS_BYTES],
    pub modulus: [u8; MODULUS_BYTES],
    pub salt: [F; 8],
}

/// Everything the statement exposes, derived from a [`DkimInput`].
#[derive(Clone, Debug)]
pub struct Derived {
    pub run: parser::Run,
    pub domain: Vec<u8>,
    pub selector: Vec<u8>,
    pub commitment: [F; 8],
    pub nullifier: [F; 8],
    pub command_hash: [u8; 32],
    pub public_inputs: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    S,
    H,
    KS,
    KQ(usize),
    KM,
    R,
    P,
}

fn compress(a: &[F; 8], b: &[F; 8], tag: u32) -> [F; 8] {
    rescue24::compress(a, b, DomainTag::from_const(tag))
}

/// 24 bytes as 8 big-endian 3-byte elements.
fn elems(bytes: &[u8]) -> [F; 8] {
    core::array::from_fn(|k| {
        F::from_u32((0..3).fold(0u32, |acc, j| (acc << 8) | u32::from(bytes[3 * k + j])))
    })
}

/// The Rescue-24 inputs of the 18 permutations (commitment: 6, nullifier: 12).
fn rescue_inputs(salt: &[F; 8], address: &[u8], signature: &[u8; MODULUS_BYTES]) -> Vec<[F; 24]> {
    let mut out = Vec::with_capacity(18);
    let absorb = |h: &[F; 8], b: &[F; 8], tag: u32, out: &mut Vec<[F; 24]>| {
        out.push(rescue24::sponge_input(h, b, DomainTag::from_const(tag)));
        compress(h, b, tag)
    };
    let mut len = [F::ZERO; 8];
    len[0] = F::from_u32(address.len() as u32);
    let mut h = absorb(salt, &len, TAG_COMMIT_LEN, &mut out);
    let mut padded = [0u8; 120];
    padded[..address.len()].copy_from_slice(address);
    for blk in padded.chunks(24) {
        h = absorb(&h, &elems(blk), TAG_COMMIT_ABSORB, &mut out);
    }
    let mut h = absorb(salt, &[F::ZERO; 8], TAG_NULLIFIER_INIT, &mut out);
    let mut sig = [0u8; 264];
    sig[..MODULUS_BYTES].copy_from_slice(signature);
    for blk in sig.chunks(24) {
        h = absorb(&h, &elems(blk), TAG_NULLIFIER_ABSORB, &mut out);
    }
    out
}

/// Parses and checks the input, and computes the public values.
pub fn derive(input: &DkimInput) -> Result<Derived, String> {
    let run = parser::run(&input.header)?;
    let tag_value = |s: State| -> Vec<u8> {
        (0..input.header.len())
            .filter(|&i| run.states[i] == s && run.steps[i].next == s)
            .map(|i| input.header[i].to_ascii_lowercase())
            .collect()
    };
    let domain = tag_value(State::ValD);
    let selector = tag_value(State::ValS);
    let at = run.address.iter().position(|&b| b == b'@').ok_or("no @")?;
    if run.address[at + 1..] != domain[..] {
        return Err("From domain differs from d=".into());
    }
    if run.address.len() > 120 {
        return Err("address longer than 120 bytes".into());
    }
    if domain.is_empty() || domain.len() > public::MAX_NAME {
        return Err("domain length".into());
    }
    if selector.is_empty() || selector.len() > public::MAX_NAME {
        return Err("selector length".into());
    }
    let n = BigUint::from_bytes_be(&input.modulus);
    let s = BigUint::from_bytes_be(&input.signature);
    if n.bits() != 2048 || !n.bit(0) {
        return Err("modulus must be odd and exactly 2048 bits".into());
    }
    if s >= n {
        return Err("signature is not below the modulus".into());
    }
    let digest = sha256::sha256(&input.header);
    let em = BigUint::from_bytes_be(&rsa::encoded_message(&digest));
    if s.modpow(&BigUint::from(65537u32), &n) != em {
        return Err("RSA signature does not verify".into());
    }
    let inputs = rescue_inputs(&input.salt, &run.address, &input.signature);
    let c = rescue24::consts();
    let out = |k: usize| -> [F; 8] {
        let st = rescue24::states(c, inputs[k]);
        core::array::from_fn(|i| st[8][i])
    };
    let commitment = out(5);
    let nullifier = out(17);
    let command_hash = sha256::sha256(&run.subject);
    let public_inputs = public::public_inputs(
        &input.modulus,
        &domain,
        &selector,
        &commitment,
        &command_hash,
        &nullifier,
    );
    Ok(Derived {
        run,
        domain,
        selector,
        commitment,
        nullifier,
        command_hash,
        public_inputs,
    })
}

fn set_signs(row: &mut [F], start: usize, value: u64, n: usize) {
    for b in 0..n {
        row[X + start + b] = if (value >> b) & 1 == 1 {
            F::NEG_ONE
        } else {
            F::ONE
        };
    }
}

fn set_word(row: &mut [F], col: usize, w: u32) {
    row[col] = F::from_u32(w & 0xffff);
    row[col + 1] = F::from_u32(w >> 16);
}

/// Per-position chain state: `(inM, p80, clen, npad)` before the byte at `pos`.
fn chain_state(pos: usize, len: usize) -> [u32; 4] {
    [
        u32::from(pos < len),
        u32::from(pos > len),
        pos.min(len) as u32,
        pos.saturating_sub(len) as u32,
    ]
}

/// Builds the main trace and the public values.
#[allow(clippy::too_many_lines)]
pub fn main_trace(input: &DkimInput) -> Result<(RowMajorMatrix<F>, Vec<F>), String> {
    let d = derive(input)?;
    let run = &d.run;
    let subject_blocks = sha256::pad(&run.subject);
    let header_blocks = sha256::pad(&input.header);
    let mut kinds = vec![Kind::S; subject_blocks.len()];
    kinds.extend(vec![Kind::H; header_blocks.len()]);
    kinds.push(Kind::KS);
    kinds.extend((0..16).map(Kind::KQ));
    kinds.push(Kind::KM);
    kinds.push(Kind::R);
    // The last row must be a padding row, so at least one P block remains.
    if kinds.len() >= NUM_BLOCKS {
        return Err(format!(
            "{} SHA-256 blocks do not fit ({} available)",
            subject_blocks.len() + header_blocks.len(),
            NUM_BLOCKS - 21
        ));
    }
    kinds.resize(NUM_BLOCKS, Kind::P);
    let rows = NUM_BLOCKS * BLOCK;
    let mut t = vec![F::ZERO; rows * WIDTH];
    for row in t.chunks_exact_mut(WIDTH) {
        row[X..X + 64].fill(F::ONE);
    }

    // SHA-256 chip rows of both chains.
    let mut sha_rows: Vec<F> = Vec::new();
    let mut h = sha256::IV;
    for b in &subject_blocks {
        h = chip::block_rows(&mut sha_rows, h, b, true);
    }
    let mut h = sha256::IV;
    for b in &header_blocks {
        h = chip::block_rows(&mut sha_rows, h, b, true);
    }
    let header_digest = h;
    for (i, src) in sha_rows.chunks_exact(chip::WIDTH).enumerate() {
        t[i * WIDTH..i * WIDTH + chip::WIDTH].copy_from_slice(src);
    }

    let n = BigUint::from_bytes_be(&input.modulus);
    let s = BigUint::from_bytes_be(&input.signature);
    let (t_limbs, borrow) = rsa::less_than(&s, &n);
    let s_limbs = rsa::limbs(&s);
    let steps = rsa::modexp_steps(&s, &n);
    let inputs = rescue_inputs(&input.salt, &run.address, &input.signature);
    let rc = rescue24::consts();

    // Parser prefix counts: SEEN flags and address length before each byte.
    let hl = input.header.len();
    let mut seen = vec![[0u32; 5]; hl + 1];
    let mut alen = vec![0u32; hl + 1];
    for i in 0..hl {
        let st = run.steps[i];
        let mut sn = seen[i];
        let mut al = alen[i];
        if run.states[i] == State::Name && parser::class_of(input.header[i]) == parser::COLON {
            match st.next {
                State::AngleDisplay | State::BareLocal0 => {
                    sn[0] += 1;
                    al = 0;
                }
                State::Subject => sn[1] += 1,
                _ => {}
            }
        }
        if let Some(k) = st.tag {
            sn[2 + k] += 1;
        }
        if st.address {
            al += 1;
        }
        seen[i + 1] = sn;
        alen[i + 1] = al;
    }
    let state_at = |pos: usize| -> State { if pos < hl { run.states[pos] } else { run.end } };

    let mut mult = [0u32; BLOCK];
    let bytes_of = |blocks: &[[u32; 16]]| -> Vec<u8> {
        blocks
            .iter()
            .flat_map(|b| b.iter().flat_map(|w| w.to_be_bytes()))
            .collect()
    };
    let (subject_padded, header_padded) = (bytes_of(&subject_blocks), bytes_of(&header_blocks));
    let mut chain_block = 0usize;
    let mut prev = Kind::P;
    for (blk, &kind) in kinds.iter().enumerate() {
        if kind != prev {
            chain_block = 0;
        }
        let next_kind = kinds.get(blk + 1).copied().unwrap_or(Kind::P);
        for j in 0..BLOCK {
            let i = blk * BLOCK + j;
            let row = &mut t[i * WIDTH..(i + 1) * WIDTH];
            for &(col, _, _) in &RANGES {
                row[col] = F::from_bool(in_range(col, j));
            }
            let flag = match kind {
                Kind::S => Some(FS),
                Kind::H => Some(FH),
                Kind::R => Some(FR),
                Kind::KS => Some(KS),
                Kind::KQ(_) => Some(KQ),
                Kind::KM => Some(KM),
                Kind::P => None,
            };
            if let Some(f) = flag {
                row[f] = F::ONE;
            }
            if let Kind::KQ(k) = kind {
                row[QC] = F::from_u32(k as u32 + 1);
            }
            let brk = kind == Kind::S && next_kind == Kind::H && j == BLOCK - 1;
            row[BRK] = F::from_bool(brk);
            let on = matches!(kind, Kind::S | Kind::H) && !brk;
            if on {
                row[SEL + j % 4] = F::ONE;
            }
            row[RG] = F::from_bool(kind == Kind::R && j < RESCUE_ROWS);
            // After the header chain, the parser's counters keep their final values.
            if !matches!(kind, Kind::S | Kind::H) {
                for k in 0..5 {
                    row[SEEN + k] = F::from_u32(seen[hl][k]);
                }
                if kind != Kind::P {
                    row[ALEN] = F::from_u32(alen[hl]);
                }
            }

            match kind {
                Kind::S | Kind::H => {
                    let (padded, len, nb) = if kind == Kind::S {
                        (&subject_padded, run.subject.len(), subject_blocks.len())
                    } else {
                        (&header_padded, hl, header_blocks.len())
                    };
                    let cmr = j < MSG_ROWS;
                    let pos = if cmr {
                        64 * chain_block + j
                    } else {
                        64 * (chain_block + 1)
                    };
                    let [inm, p80, clen, npad] = chain_state(pos, len);
                    row[CM] = F::from_bool(cmr);
                    row[INM] = F::from_u32(inm);
                    row[P80] = F::from_u32(p80);
                    row[CLEN] = F::from_u32(clen);
                    row[NPAD] = F::from_u32(npad);
                    let last = chain_block == nb - 1;
                    row[LASTB] = F::from_bool(last);
                    if cmr {
                        let b = padded[pos];
                        row[BYTE] = F::from_u32(u32::from(b));
                        let bits = parser::class_bits(b);
                        for k in 0..parser::NUM_CLASS_BITS {
                            row[IND + k] = F::from_u32((bits >> k) & 1);
                        }
                        mult[usize::from(b)] += 1;
                        row[PB] = F::from_u32(inm);
                        row[ENDR] = F::from_bool(inm == 0 && p80 == 0);
                        row[ZR] = F::from_bool(inm == 0 && p80 == 1);
                    } else if last && j == BLOCK - 1 {
                        for k in 0..6 {
                            row[IND + k] = F::from_u32(((npad - 9) >> k) & 1);
                        }
                    }
                    if kind == Kind::H {
                        let ph = cmr && inm == 1;
                        row[PH] = F::from_bool(ph);
                        let state = state_at(pos);
                        row[STATE + state as usize] = F::ONE;
                        let p = pos.min(hl);
                        for k in 0..5 {
                            row[SEEN + k] = F::from_u32(seen[p][k]);
                        }
                        row[ALEN] = F::from_u32(alen[p]);
                        if ph {
                            let b = input.header[pos];
                            let cls = parser::class_of(b);
                            let st = run.steps[pos];
                            let ck = state == State::Name && cls == parser::COLON;
                            row[CK] = F::from_bool(ck);
                            row[AA] = F::from_bool(st.address);
                            row[AI] = F::from_bool(
                                ck && matches!(st.next, State::AngleDisplay | State::BareLocal0),
                            );
                            row[CC] = F::from_bool(state == State::ValC && cls == parser::SEMI);
                        } else if cmr && inm == 0 && p80 == 0 {
                            row[CC] = F::from_bool(state == State::ValC);
                        }
                    }
                }
                Kind::KS | Kind::KQ(_) | Kind::KM => {
                    for k in 0..8 {
                        let w = if kind == Kind::KM && (DIGEST_ROW..DIGEST_ROW + 8).contains(&j) {
                            let m = j - DIGEST_ROW;
                            if k + m < 8 { header_digest[k + m] } else { 0 }
                        } else if kind == Kind::KM && j > DIGEST_ROW + 7 {
                            0
                        } else {
                            header_digest[k]
                        };
                        set_word(row, REG + 2 * k, w);
                    }
                    if j < LIMBS {
                        let k = LIMBS - 1 - j;
                        match kind {
                            Kind::KS => {
                                set_signs(row, 0, u64::from(t_limbs[k]), 11);
                                set_signs(row, 11, u64::from(s_limbs[k]), 11);
                                set_signs(row, 22, u64::from(borrow[k]), 1);
                            }
                            Kind::KQ(_) | Kind::KM => {
                                let idx = if let Kind::KQ(st) = kind { st } else { 16 };
                                let w = &steps[idx].2;
                                set_signs(row, 0, u64::from(w.q[k]), 11);
                                set_signs(row, 11, u64::from(w.r[k]), 11);
                                let clo = (w.c[k] + CARRY_OFFSET) as u64;
                                let chi = (if k + LIMBS < w.c.len() {
                                    w.c[k + LIMBS]
                                } else {
                                    0
                                } + CARRY_OFFSET) as u64;
                                set_signs(row, 22, clo, 20);
                                set_signs(row, 42, chi, 20);
                            }
                            _ => unreachable!(),
                        }
                    } else if kind == Kind::KM && (DIGEST_ROW..DIGEST_ROW + 8).contains(&j) {
                        set_signs(row, 0, u64::from(header_digest[j - DIGEST_ROW]), 32);
                    }
                }
                Kind::R => {
                    row[SALT..SALT + 8].copy_from_slice(&input.salt);
                    if j < RESCUE_ROWS {
                        let (perm, r) = (j / 8, j % 8);
                        let st = rescue24::states(rc, inputs[perm]);
                        row[RX..RX + 24].copy_from_slice(&st[r]);
                        row[RY..RY + 24].copy_from_slice(&st[r + 1]);
                        let absorbing = (1..6).contains(&perm) || (7..18).contains(&perm);
                        if absorbing {
                            for k in 0..8 {
                                if r + k < 8 {
                                    row[INB + k] = inputs[perm][8 + r + k];
                                }
                            }
                            set_signs(
                                row,
                                0,
                                u64::from(inputs[perm][8 + r].as_canonical_u32()),
                                24,
                            );
                        }
                    }
                }
                Kind::P => {}
            }
        }
        chain_block += 1;
        prev = kind;
    }
    // The chip's block-boundary step carries the final FIFO (the header digest) into KS row 0.
    let ks0 = kinds.iter().position(|&k| k == Kind::KS).unwrap() * BLOCK;
    let fifo = chip::HP..chip::HQ + 8;
    let src = t[(ks0 - 1) * WIDTH + fifo.start..(ks0 - 1) * WIDTH + fifo.end].to_vec();
    t[ks0 * WIDTH + fifo.start..ks0 * WIDTH + fifo.end].copy_from_slice(&src);
    for (j, &m) in mult.iter().enumerate() {
        t[j * WIDTH + MULT] = F::from_u32(m);
    }
    let pis = d.public_inputs.iter().map(|&v| F::from_u32(v)).collect();
    Ok((RowMajorMatrix::new(t, WIDTH), pis))
}
