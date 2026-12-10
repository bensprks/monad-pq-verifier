//! Constraints of the DKIM AIR. Every constraint has degree at most 4 counting committed and
//! periodic columns as degree 1; the comments name the rows each one binds.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use super::layout::*;
use super::parser::{
    self, ALL_STATES, COLON_TARGETS, Check, DKIM_STATES, NUM_CLASSES, State, Token,
};
use super::public::{self, NUM_PUBLIC};
use super::{TAG_COMMIT_ABSORB, TAG_COMMIT_LEN, TAG_NULLIFIER_ABSORB, TAG_NULLIFIER_INIT};
use crate::sha256::chip::{self, Selectors};
use crate::stark_gen::CHALLENGE_BITS;
use crate::{EF, F};

/// Challenge indices: `gamma` for every random linear combination and polynomial identity, `beta`
/// for the byte-class lookup.
pub const CH_GAMMA: usize = 0;
pub const CH_BETA: usize = 1;
/// Challenge-dependent values: `N(gamma)`, and the Horner RLCs (seeded with 1) of the public domain
/// and selector bytes.
pub const CV_N: usize = 0;
pub const CV_DOMAIN: usize = 1;
pub const CV_SELECTOR: usize = 2;

pub struct DkimAir {
    periodic: Vec<Vec<F>>,
}

impl DkimAir {
    pub fn new() -> Self {
        Self {
            periodic: periodic_columns(),
        }
    }
}

impl Default for DkimAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<F> for DkimAir {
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

impl crate::aux_stark::AuxAir<F, EF> for DkimAir {
    fn num_aux_challenges(&self) -> usize {
        2
    }

    fn aux_width(&self) -> usize {
        AUX_WIDTH
    }

    fn num_challenge_values(&self) -> usize {
        3
    }

    fn generate_aux_trace(
        &self,
        main: &RowMajorMatrix<F>,
        public_values: &[F],
        challenges: &[EF],
    ) -> RowMajorMatrix<EF> {
        super::aux::aux_trace(
            main,
            &self.challenge_values(public_values, challenges),
            challenges,
        )
    }

    fn challenge_values(&self, public_values: &[F], challenges: &[EF]) -> Vec<EF> {
        public::challenge_values(public_values, challenges[CH_GAMMA])
    }

    /// The argument's checks are polynomial identities in `gamma` of degree at most `2^15` (the
    /// longest Horner sum runs over the trace; RSA identities have degree 373), and the LogUp sum,
    /// a rational identity in `beta` over `2^14` rows against a 256-entry table. A union bound over
    /// fewer than `2^9` such identities loses at most `9 + 15 + 1` bits from the challenge field.
    fn aux_soundness_bits(&self, log_n: usize) -> Option<f64> {
        Some(CHALLENGE_BITS as f64 - (log_n + 1 + 1 + 9) as f64)
    }
}

/// Sum of `coeff_b * bit_b` over sign columns `s_b = 1 - 2 bit_b`.
fn bits_value<E: PrimeCharacteristicRing + Clone>(signs: &[E], weight: impl Fn(usize) -> E) -> E {
    // 2^-1 mod p.
    let half = E::from_u32(0x3f80_0001);
    signs.iter().enumerate().fold(E::ZERO, |acc, (b, s)| {
        acc + weight(b) * (E::ONE - s.clone()) * half.clone()
    })
}

/// The `(state, class)` pairs whose step satisfies `f`.
fn with<'a>(f: &'a dyn Fn(parser::Step) -> bool) -> impl Fn(State, usize) -> bool + 'a {
    move |s, k| parser::step(s, k).is_some_and(f)
}

fn horner1<E: PrimeCharacteristicRing + Clone>(gamma: &E, bytes: &[u8]) -> E {
    bytes.iter().fold(E::ONE, |acc, &b| {
        acc * gamma.clone() + E::from_u32(u32::from(b))
    })
}

impl<AB: PermutationAirBuilder<F = F, EF = EF>> Air<AB> for DkimAir {
    #[allow(clippy::too_many_lines)]
    fn eval(&self, builder: &mut AB) {
        type E<AB> = <AB as AirBuilder>::Expr;
        type X<AB> = <AB as ExtensionBuilder>::ExprEF;
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let l = |i: usize| -> E<AB> { local[i].into() };
        let n = |i: usize| -> E<AB> { next[i].into() };
        let pv: Vec<E<AB>> = builder.public_values().iter().map(|&v| v.into()).collect();
        let per: Vec<E<AB>> = builder
            .periodic_values()
            .iter()
            .map(|&v| v.into())
            .collect();
        let p = |i: usize| per[i].clone();
        let e = |row: usize| p(one_hot(row));
        let perm = builder.permutation();
        let a: Vec<X<AB>> = perm.current_slice().iter().map(|&v| v.into()).collect();
        let an: Vec<X<AB>> = perm.next_slice().iter().map(|&v| v.into()).collect();
        let gamma: X<AB> = builder.permutation_randomness()[CH_GAMMA].into();
        let beta: X<AB> = builder.permutation_randomness()[CH_BETA].into();
        let cv: Vec<X<AB>> = builder
            .permutation_values()
            .iter()
            .map(|v| v.clone().into())
            .collect();
        let x = |v: E<AB>| -> X<AB> { X::<AB>::from(v) };
        let c = |v: u32| -> E<AB> { E::<AB>::from_u32(v) };
        let one = E::<AB>::ONE;

        let mut gp: Vec<X<AB>> = vec![X::<AB>::ONE, gamma.clone()];
        for k in 2..=32 {
            gp.push(gp[k - 1].clone() * gamma.clone());
        }
        let g64 = gp[32].clone() * gp[32].clone();
        let g128 = g64.clone() * g64.clone();
        let g187 = g128.clone() * gp[32].clone() * gp[24].clone() * gp[3].clone();
        let g261 = g128.clone() * g128.clone() * gp[5].clone();
        let shift = gamma.clone() - x(c(1 << 11));

        let (fs, fh, fr, ks, kq, km) = (l(FS), l(FH), l(FR), l(KS), l(KQ), l(KM));
        let fk = ks.clone() + kq.clone() + km.clone();
        let all = fs.clone() + fh.clone() + fr.clone() + fk.clone();
        let bnd = e(BLOCK - 1);
        let tr = builder.is_transition();
        let sign = |i: usize| l(X + i);
        let signs =
            |start: usize, len: usize| -> Vec<E<AB>> { (start..start + len).map(sign).collect() };
        let bits = |start: usize, len: usize| bits_value(&signs(start, len), |b| c(1 << b));
        let bits_g = |start: usize, len: usize| -> X<AB> {
            let s: Vec<X<AB>> = signs(start, len).into_iter().map(x).collect();
            bits_value(&s, |b| gp[b].clone())
        };

        // ---- block types ---------------------------------------------------------------------
        for f in [FS, FH, FR, KS, KQ, KM] {
            builder.assert_bool(l(f));
        }
        builder.assert_bool(all.clone());
        for f in [FS, FH, FR, KS, KQ, KM, QC] {
            builder.assert_zero((one.clone() - bnd.clone()) * (n(f) - l(f)));
        }
        builder.when_first_row().assert_one(l(FS));
        builder.when_last_row().assert_zero(all.clone());
        {
            let mut b = builder.when(bnd.clone() * tr.clone());
            let nall = n(FS) + n(FH) + n(FR) + n(KS) + n(KQ) + n(KM);
            b.assert_zero(n(FS) * (one.clone() - fs.clone()));
            b.assert_zero(fs.clone() * (one.clone() - n(FS) - n(FH)));
            b.assert_zero(n(FH) * (one.clone() - fs.clone() - fh.clone()));
            b.assert_zero(fh.clone() * (one.clone() - n(FH) - n(KS)));
            b.assert_zero(n(KS) * (one.clone() - fh.clone()));
            b.assert_zero(ks.clone() * (one.clone() - n(KQ)));
            b.assert_zero(n(KQ) * (one.clone() - ks.clone() - kq.clone()));
            b.assert_zero(kq.clone() * (one.clone() - n(KQ) - n(KM)));
            b.assert_zero(n(KM) * (one.clone() - kq.clone()));
            b.assert_zero(km.clone() * (one.clone() - n(FR)));
            b.assert_zero(n(FR) * (one.clone() - km.clone()));
            b.assert_zero(fr.clone() * nall.clone());
            b.assert_zero((one.clone() - all.clone()) * nall);
            b.assert_zero(ks.clone() * (n(QC) - one.clone()));
            b.assert_zero(kq.clone() * n(KQ) * (n(QC) - l(QC) - one.clone()));
            b.assert_zero(kq.clone() * n(KM) * (l(QC) - c(16)));
        }
        builder.assert_zero(l(BRK) - bnd.clone() * fs.clone() * n(FH));

        // ---- row ranges ----------------------------------------------------------------------
        for &(col, lo, hi) in &RANGES {
            let before = (lo + BLOCK - 1) % BLOCK;
            builder.assert_zero((n(col) - l(col)) * (one.clone() - e(before) - e(hi)));
            builder.assert_zero(e(lo) * (l(col) - one.clone()));
            builder.assert_zero(e((hi + 1) % BLOCK) * l(col));
        }

        // ---- SHA-256 chains --------------------------------------------------------------------
        let on = fs.clone() + fh.clone() - l(BRK);
        let ps = |j: usize| p(PER_SHA + j);
        let per_sel = [
            ps(chip::PER_SEL0),
            ps(chip::PER_SEL1),
            ps(chip::PER_SEL2),
            one.clone() - ps(chip::PER_SEL0) - ps(chip::PER_SEL1) - ps(chip::PER_SEL2),
        ];
        for (j, s) in per_sel.iter().enumerate() {
            builder.assert_zero(l(SEL + j) - on.clone() * s.clone());
        }
        let sels = Selectors {
            sel: core::array::from_fn(|j| l(SEL + j)),
            k_lo: ps(chip::PER_K_LO),
            k_hi: ps(chip::PER_K_HI),
            fin: ps(chip::PER_FIN),
            last: ps(chip::PER_LAST),
            on: Some(on),
        };
        chip::eval(builder, &local, &next, &sels);
        builder.assert_zero((fs.clone() + fh.clone()) * (one.clone() - l(chip::ACT)));
        let iv = crate::sha256::IV;
        let iv_fifo = chip::iv_fifo();
        let brk = l(BRK);
        for k in 0..8 {
            for (h, v) in [(0, iv[k] & 0xffff), (1, iv[k] >> 16)] {
                builder.when_first_row().assert_eq(l(REG + 2 * k + h), c(v));
                builder.assert_zero(brk.clone() * (n(REG + 2 * k + h) - c(v)));
            }
            for (h, v) in [(0, iv_fifo[k] & 0xffff), (1, iv_fifo[k] >> 16)] {
                builder
                    .when_first_row()
                    .assert_eq(l(chip::HP + 2 * k + h), c(v));
                builder.assert_zero(brk.clone() * (n(chip::HP + 2 * k + h) - c(v)));
            }
        }
        // The Subject digest (FIFO at the chain break) is the public command hash.
        for k in 0..8 {
            let col = public::digest_fifo_col(k);
            builder
                .assert_zero(brk.clone() * (l(col + 1) - pv[public::OFF_COMMAND + 2 * k].clone()));
            builder
                .assert_zero(brk.clone() * (l(col) - pv[public::OFF_COMMAND + 2 * k + 1].clone()));
        }

        // ---- byte lane and padding ---------------------------------------------------------------
        let (cm, inm, p80) = (l(CM), l(INM), l(P80));
        let chain = fs.clone() + fh.clone();
        builder.assert_zero(cm.clone() - l(MSG) * chain.clone());
        builder.assert_zero(l(PB) - cm.clone() * inm.clone());
        builder.assert_zero(
            l(ENDR) - cm.clone() * (one.clone() - inm.clone()) * (one.clone() - p80.clone()),
        );
        builder.assert_zero(l(ZR) - cm.clone() * (one.clone() - inm.clone()) * p80.clone());
        let byte = l(BYTE);
        builder.assert_zero(
            cm.clone() * ps(chip::PER_SEL0) * (c(256) * byte.clone() + n(BYTE) - l(chip::W + 1)),
        );
        builder.assert_zero(
            cm.clone() * ps(chip::PER_SEL2) * (c(256) * byte.clone() + n(BYTE) - l(chip::W)),
        );
        builder.assert_zero(l(ENDR) * (byte.clone() - c(0x80)));
        let tail = e(62) + e(63);
        builder.assert_zero(l(ZR) * byte.clone() - l(ZR) * l(LASTB) * tail * byte.clone());
        builder.assert_zero(
            l(LASTB) * cm.clone() * e(62) * (c(256) * byte.clone() + n(BYTE) - c(8) * l(CLEN)),
        );
        builder.assert_zero(cm.clone() * n(INM) * (one.clone() - inm.clone()));
        builder.assert_zero(cm.clone() * (n(P80) - p80.clone() - l(ENDR)));
        builder.assert_zero(cm.clone() * (n(CLEN) - l(CLEN) - inm.clone()));
        builder.assert_zero(cm.clone() * (n(NPAD) - l(NPAD) - one.clone() + inm.clone()));
        let same_chain = fs.clone() * n(FS) + fh.clone() * n(FH);
        for col in [INM, P80, CLEN, NPAD] {
            builder.assert_zero(
                (chain.clone() - cm.clone()) * (one.clone() - bnd.clone()) * (n(col) - l(col)),
            );
            builder
                .when_transition()
                .assert_zero(bnd.clone() * same_chain.clone() * (n(col) - l(col)));
        }
        builder.assert_zero(chain.clone() * (one.clone() - bnd.clone()) * (n(LASTB) - l(LASTB)));
        builder
            .when_transition()
            .assert_zero(bnd.clone() * same_chain.clone() * l(LASTB));
        builder.when_transition().assert_zero(
            bnd.clone() * (fs.clone() * n(FH) + fh.clone() * n(KS)) * (one.clone() - l(LASTB)),
        );
        // Chain end: 9..=72 padding bytes (the minimal SHA-256 padding), via 6 class bits.
        let end = bnd.clone() * l(LASTB);
        let npad_bits = (0..6).fold(E::<AB>::ZERO, |acc, k| acc + c(1 << k) * l(IND + k));
        builder.assert_zero(end.clone() * (l(NPAD) - c(9) - npad_bits));
        for k in 0..6 {
            builder.assert_zero(end.clone() * l(IND + k) * (one.clone() - l(IND + k)));
        }
        for k in 0..parser::NUM_CLASS_BITS {
            builder.assert_zero(cm.clone() * l(IND + k) * (one.clone() - l(IND + k)));
        }
        let start_pins = |b: &mut AB, sel: E<AB>, row: &dyn Fn(usize) -> E<AB>| {
            b.assert_zero(sel.clone() * (row(INM) - E::<AB>::ONE));
            b.assert_zero(sel.clone() * row(P80));
            b.assert_zero(sel.clone() * row(CLEN));
            b.assert_zero(sel * row(NPAD));
        };
        let first = builder.is_first_row();
        start_pins(builder, first, &l);
        start_pins(builder, brk.clone(), &n);

        // Byte-class lookup: q = class bits + 2^16 * byte against the period-256 table.
        let q = (0..parser::NUM_CLASS_BITS).fold(c(1 << 16) * byte.clone(), |acc, k| {
            acc + c(1 << k) * l(IND + k)
        });
        let table = p(PER_TABLE);
        builder.assert_zero_ext(
            (an[A_LOG].clone() - a[A_LOG].clone())
                * (beta.clone() - x(q.clone()))
                * (beta.clone() - x(table.clone()))
                - x(cm.clone()) * (beta.clone() - x(table))
                + x(l(MULT)) * (beta.clone() - x(q)),
        );

        // Subject RLC over the S chain's message bytes (seeded with 1).
        builder.assert_zero_ext(x(builder.is_first_row()) * (a[A_SR].clone() - X::<AB>::ONE));
        builder.assert_zero_ext(
            x(fs.clone() * l(PB))
                * (an[A_SR].clone() - a[A_SR].clone() * gamma.clone() - x(byte.clone())),
        );
        builder.assert_zero_ext(
            x(fs.clone() * (one.clone() - l(PB)) + fh.clone())
                * (an[A_SR].clone() - a[A_SR].clone()),
        );

        // ---- header parser -----------------------------------------------------------------------
        builder.assert_zero(l(PH) - l(PB) * fh.clone());
        let ph = l(PH);
        let st = |s: State| l(STATE + s as usize);
        let nst = |s: State| n(STATE + s as usize);
        let ind = |k: usize| l(IND + k);
        // Σ over classes in `set`, or 1 - Σ over the rest when that is shorter (classes are one-hot
        // on byte rows).
        let class_sum = |set: &[usize]| -> E<AB> {
            if set.len() * 2 <= NUM_CLASSES {
                set.iter().fold(E::<AB>::ZERO, |acc, &k| acc + ind(k))
            } else {
                (0..NUM_CLASSES)
                    .filter(|k| !set.contains(k))
                    .fold(one.clone(), |acc, k| acc - ind(k))
            }
        };
        // Σ_s state_s * [class of the byte satisfies pred(s, class)].
        let over = |pred: &dyn Fn(State, usize) -> bool| -> E<AB> {
            ALL_STATES.iter().fold(E::<AB>::ZERO, |acc, &s| {
                let set: Vec<usize> = (0..NUM_CLASSES).filter(|&k| pred(s, k)).collect();
                if set.is_empty() {
                    acc
                } else {
                    acc + st(s) * class_sum(&set)
                }
            })
        };
        let colon_name = st(State::Name) * ind(parser::COLON);
        builder.assert_zero(l(CK) - ph.clone() * colon_name.clone());
        builder.assert_zero(l(AA) - ph.clone() * over(&with(&|s| s.address)));
        let from_t = nst(State::AngleDisplay) + nst(State::BareLocal0);
        builder.assert_zero(l(AI) - l(CK) * from_t.clone());
        // This row and the next are both in H (H blocks chain across their boundaries).
        let hnext = fh.clone() - bnd.clone() * fh.clone() * (one.clone() - n(FH));
        let fh_hold = hnext.clone() - ph.clone();
        let mut onehot = E::<AB>::ZERO;
        for &t in &ALL_STATES {
            let inc = over(&with(&|s| s.next == t));
            let gate = if COLON_TARGETS.contains(&t) {
                ph.clone() * (one.clone() - l(CK))
            } else {
                ph.clone()
            };
            builder.assert_zero(gate * (nst(t) - inc) + fh_hold.clone() * (nst(t) - st(t)));
            builder.assert_zero(fh.clone() * st(t) * (one.clone() - st(t)));
            onehot += st(t);
        }
        builder.assert_zero(fh.clone() * (onehot - one.clone()));
        builder.assert_zero(brk.clone() * (nst(State::Name) - one.clone()));

        // Token accumulator.
        let t = a[A_T].clone();
        let tn = an[A_T].clone();
        let lower = over(&with(&|s| s.token == Token::Lower));
        let raw = over(&with(&|s| s.token == Token::Raw));
        let reset = over(&with(&|s| s.token == Token::Reset)) + colon_name;
        let lb = byte.clone() + c(32) * ind(parser::UP);
        builder.assert_zero_ext(
            x(ph.clone())
                * (tn.clone()
                    - x(lower.clone()) * (t.clone() * gamma.clone() + x(lb.clone()))
                    - x(raw.clone()) * (t.clone() * gamma.clone() + x(byte.clone()))
                    - x(reset.clone())
                    - x(one.clone() - lower - raw - reset) * t.clone()),
        );
        builder.assert_zero_ext(x(fh_hold.clone()) * (tn.clone() - t.clone()));
        builder.assert_zero_ext(x(brk.clone()) * (tn.clone() - X::<AB>::ONE));

        // Field names at the colon.
        let rlc = |s: &[u8]| horner1(&gamma, s);
        let (r_from, r_subj, r_dkim) = (rlc(b"from"), rlc(b"subject"), rlc(b"dkim-signature"));
        let ck = l(CK);
        builder.assert_zero_ext(x(ck.clone() * nst(State::Subject)) * (t.clone() - r_subj.clone()));
        builder.assert_zero_ext(x(ck.clone() * from_t.clone()) * (t.clone() - r_from.clone()));
        builder.assert_zero_ext(x(ck.clone() * nst(State::TagStart)) * (t.clone() - r_dkim));
        builder.assert_zero_ext(
            x(fh.clone())
                * ((t.clone() - r_from) * (t.clone() - r_subj) * a[A_NI].clone()
                    - x(ck.clone() * nst(State::OtherValue))),
        );

        // From and Subject occur once; d=, s=, c= occur once.
        let seen_inc = [
            ck.clone() * from_t.clone(),
            ck.clone() * nst(State::Subject),
            ph.clone() * st(State::PendD) * ind(parser::EQ),
            ph.clone() * st(State::PendS) * ind(parser::EQ),
            ph.clone() * st(State::PendC) * ind(parser::EQ),
        ];
        for (k, inc) in seen_inc.into_iter().enumerate() {
            builder.assert_zero(fh.clone() * (n(SEEN + k) - l(SEEN + k) - inc.clone()));
            builder.assert_zero(inc * l(SEEN + k));
            builder.assert_zero(brk.clone() * n(SEEN + k));
        }

        // From address: RLC with powers of gamma, its length, reset at the From colon.
        let (ar, arn) = (a[A_AR].clone(), an[A_AR].clone());
        let (pw, pwn) = (a[A_PW].clone(), an[A_PW].clone());
        let (aa, ai) = (l(AA), l(AI));
        builder.assert_zero_ext(
            x(fh.clone())
                * (arn.clone() - ar.clone() - x(aa.clone()) * pw.clone() * x(lb.clone())
                    + x(ai.clone()) * ar.clone()),
        );
        let carry_on = fk.clone() + fr.clone() * (one.clone() - bnd.clone());
        builder.assert_zero_ext(x(carry_on.clone()) * (arn.clone() - ar.clone()));
        builder.assert_zero(fh.clone() * (n(ALEN) - l(ALEN) - aa.clone() + ai.clone() * l(ALEN)));
        builder.assert_zero(carry_on.clone() * (n(ALEN) - l(ALEN)));
        builder.assert_zero_ext(
            x(hnext) * (pwn.clone() - pw.clone())
                - x(fh.clone() * aa) * (pw.clone() * gamma.clone() - pw.clone())
                - x(fh.clone() * ai) * (X::<AB>::ONE - pw.clone()),
        );

        // Token checks.
        let endh = l(ENDR) * fh.clone();
        let chk = |c: Check| -> E<AB> {
            let steps = over(&with(&|s| s.check == c));
            let ends = ALL_STATES
                .iter()
                .filter(|&&s| parser::end_check(s) == c)
                .fold(E::<AB>::ZERO, |acc, &s| acc + st(s));
            ph.clone() * steps + endh.clone() * ends
        };
        builder.assert_zero_ext(x(chk(Check::Subject)) * (t.clone() - a[A_SR].clone()));
        builder.assert_zero_ext(x(chk(Check::Domain)) * (t.clone() - cv[CV_DOMAIN].clone()));
        builder.assert_zero_ext(x(chk(Check::Selector)) * (t.clone() - cv[CV_SELECTOR].clone()));
        builder.assert_zero(l(CC) - chk(Check::Canon));
        builder.assert_zero_ext(
            parser::CANON_VALUES
                .iter()
                .fold(x(l(CC)), |acc, v| acc * (t.clone() - rlc(v))),
        );
        // End of H: inside the DKIM-Signature field, every required field and tag seen.
        let in_dkim = DKIM_STATES
            .iter()
            .fold(E::<AB>::ZERO, |acc, &s| acc + st(s));
        builder.assert_zero(endh.clone() * (one.clone() - in_dkim));
        for k in 0..5 {
            builder.assert_zero(endh.clone() * (one.clone() - l(SEEN + k)));
        }

        // ---- RSA ---------------------------------------------------------------------------------
        let lr = l(LR);
        let q = bits(0, 11);
        let r = bits(11, 11);
        let clo = bits(22, 20) - c(1 << 19);
        let chi = bits(42, 20) - c(1 << 19);
        let cb = bits(22, 1);
        let r_g = bits_g(11, 11);
        let (ev, evn) = (a[A_T].clone(), an[A_T].clone());
        let (rv, rvn) = (a[A_PW].clone(), an[A_PW].clone());
        let (ap, apn) = (a[A_SR].clone(), an[A_SR].clone());
        let (sc, scn) = (a[A_NI].clone(), an[A_NI].clone());
        let (sb, sbn) = (a[A_SB].clone(), an[A_SB].clone());
        let ng = cv[CV_N].clone();
        let ksq = ks.clone() + kq.clone();
        builder.assert_zero_ext(
            x(ksq.clone() * lr.clone()) * (rvn.clone() - rv.clone() * gamma.clone() - x(r.clone())),
        );
        builder.assert_zero_ext(
            x(ksq.clone() * (one.clone() - lr.clone()) * (one.clone() - bnd.clone()))
                * (rvn.clone() - rv.clone()),
        );
        builder.assert_zero_ext(x(e(0) * ksq.clone()) * rv.clone());
        builder.assert_zero_ext(
            x(lr.clone() * ks.clone())
                * (evn.clone()
                    - ev.clone() * gamma.clone()
                    - x(q.clone())
                    - shift.clone() * x(cb.clone()))
                + x(lr.clone() * (kq.clone() + km.clone()))
                    * (evn.clone() - ev.clone() * gamma.clone()
                        + ng.clone() * x(q)
                        + x(r.clone())
                        + shift.clone() * (x(clo) + g187.clone() * x(chi))),
        );
        builder.assert_zero_ext(x(e(0) * fk.clone()) * ev.clone());
        let e187 = e(DIGEST_ROW);
        builder.assert_zero_ext(
            x(e187.clone() * ks.clone()) * (rv.clone() + ev.clone() + X::<AB>::ONE - ng.clone()),
        );
        builder
            .assert_zero_ext(x(e187.clone() * kq.clone()) * (ap.clone() * ap.clone() + ev.clone()));
        builder
            .assert_zero_ext(x(e187.clone() * km.clone()) * (ap.clone() * sc.clone() + ev.clone()));
        builder.assert_zero(e(0) * ks.clone() * cb);
        builder.assert_zero_ext(
            x(fk.clone() * (one.clone() - bnd.clone())) * (apn.clone() - ap.clone()),
        );
        builder.assert_zero_ext(x(tr.clone() * bnd.clone() * (n(KQ) + n(KM))) * (apn - rv.clone()));
        builder
            .assert_zero_ext(x(tr.clone() * bnd.clone() * ks.clone()) * (scn.clone() - rv.clone()));
        builder
            .assert_zero_ext(x(kq.clone() + km.clone() * (one.clone() - bnd.clone())) * (scn - sc));
        builder.assert_zero_ext(
            x(ks.clone() * lr.clone()) * (sbn.clone() - sb.clone() * gp[11].clone() - r_g.clone()),
        );
        builder.assert_zero_ext(x(e(0) * ks.clone()) * sb.clone());
        builder.assert_zero_ext(
            x(ks.clone() * (one.clone() - lr.clone())
                + kq.clone()
                + km.clone()
                + fr.clone() * (one.clone() - bnd.clone()))
                * (sbn - sb.clone()),
        );
        // EM: constant limbs 186..24, then the digest through bit RLCs on both sides.
        builder.assert_zero(km.clone() * l(EMR) * (r - c(0x7ff) + p(PER_EMD)));
        let dw = l(DW);
        builder.assert_zero_ext(
            x(km.clone() * (lr.clone() - l(EMR)))
                * (rvn.clone() - rv.clone() * gp[11].clone() - r_g),
        );
        builder.assert_zero_ext(x(km.clone() * e(EM_CONST_ROWS)) * rv.clone());
        builder.assert_zero_ext(x(km.clone() * dw.clone()) * (rvn.clone() - rv.clone()));
        builder.assert_zero_ext(
            x(km.clone() * dw.clone())
                * (evn.clone()
                    - x(one.clone() - e187.clone()) * ev.clone() * gp[32].clone()
                    - bits_g(0, 32)),
        );
        builder.assert_zero_ext(x(km.clone() * e(DIGEST_ROW + 8)) * (rv - ev - g261));
        builder
            .assert_zero(km.clone() * dw.clone() * (chip::limb_of_signs(&signs(0, 16)) - l(REG)));
        builder.assert_zero(
            km.clone() * dw.clone() * (chip::limb_of_signs(&signs(16, 16)) - l(REG + 1)),
        );
        let rot = km.clone() * (dw - e(DIGEST_ROW + 7));
        for i in 0..14 {
            builder.assert_zero(rot.clone() * (n(REG + i) - l(REG + i + 2)));
        }
        for i in 0..16 {
            builder
                .assert_zero((ksq.clone() + km.clone() * lr.clone()) * (n(REG + i) - l(REG + i)));
        }

        // ---- Rescue-24 ---------------------------------------------------------------------------
        let rc = crate::rescue24::consts();
        let rg = l(RG);
        builder.assert_zero(rg.clone() - fr.clone() * l(RA));
        let rx = |i: usize| l(RX + i);
        let ry = |i: usize| l(RY + i);
        let x3: Vec<E<AB>> = (0..24).map(|i| rx(i).cube()).collect();
        for lane in 0..24 {
            let lhs = (0..24).fold(p(PER_C0 + lane), |acc, b| {
                acc + x3[b].clone() * E::<AB>::from(rc.m[lane][b])
            });
            let z = (0..24).fold(-p(PER_D + lane), |acc, b| {
                acc + ry(b) * E::<AB>::from(rc.mi[lane][b])
            });
            builder.assert_zero(rg.clone() * (lhs - z.cube()));
        }
        let (f0, l7) = (p(PER_F0), p(PER_L7));
        for i in 0..24 {
            builder.assert_zero(rg.clone() * (one.clone() - l7.clone()) * (n(RX + i) - ry(i)));
        }
        let link = one.clone() - e(COMMIT_OUT_ROW) - e(NULL_OUT_ROW);
        for i in 0..8 {
            builder.assert_zero(rg.clone() * l7.clone() * link.clone() * (n(RX + i) - ry(i)));
        }
        let start = rg.clone() * f0.clone();
        let tag = c(TAG_COMMIT_LEN) * e(0)
            + c(TAG_COMMIT_ABSORB) * l(AD)
            + c(TAG_NULLIFIER_INIT) * e(NULL_START_ROW)
            + c(TAG_NULLIFIER_ABSORB) * l(SG);
        builder.assert_zero(start.clone() * (rx(16) - tag));
        for j in 17..24 {
            builder.assert_zero(start.clone() * rx(j));
        }
        let salt_rows = fr.clone() * (e(0) + e(NULL_START_ROW));
        for i in 0..8 {
            builder.assert_zero(salt_rows.clone() * (rx(i) - l(SALT + i)));
            builder.assert_zero(
                fr.clone() * (one.clone() - bnd.clone()) * (n(SALT + i) - l(SALT + i)),
            );
        }
        builder.assert_zero(fr.clone() * e(0) * (rx(8) - l(ALEN)));
        for j in 9..16 {
            builder.assert_zero(fr.clone() * e(0) * rx(j));
        }
        for j in 8..16 {
            builder.assert_zero(fr.clone() * e(NULL_START_ROW) * rx(j));
        }
        let absorb = l(AD) + l(SG);
        for i in 0..8 {
            builder.assert_zero(start.clone() * absorb.clone() * (l(INB + i) - rx(8 + i)));
        }
        for i in 0..7 {
            builder.assert_zero(
                fr.clone()
                    * absorb.clone()
                    * (one.clone() - l7.clone())
                    * (n(INB + i) - l(INB + i + 1)),
            );
        }
        builder.assert_zero(fr.clone() * absorb.clone() * (l(INB) - bits(0, 24)));
        // Address bytes (big-endian in each element) against the parser's RLC, ascending powers.
        let byte_val = |start: usize| -> X<AB> { x(bits(start, 8)) };
        let elem_g = byte_val(16) + gamma.clone() * byte_val(8) + gp[2].clone() * byte_val(0);
        let fad = fr.clone() * l(AD);
        builder.assert_zero_ext(x(fad.clone()) * (tn.clone() - t.clone() - pw.clone() * elem_g));
        builder.assert_zero_ext(x(fad) * (pwn - pw.clone() * gp[3].clone()));
        builder.assert_zero_ext(x(fr.clone() * e(8)) * t.clone());
        builder.assert_zero_ext(x(fr.clone() * e(8)) * (pw - X::<AB>::ONE));
        builder.assert_zero_ext(x(fr.clone() * e(NULL_START_ROW)) * (t.clone() - ar));
        // Signature bits (264-byte big-endian, 8 zero bytes appended) against the RSA side.
        builder.assert_zero_ext(
            x(fr.clone() * l(SG)) * (tn - t.clone() * gp[24].clone() - bits_g(0, 24)),
        );
        builder.assert_zero_ext(x(fr.clone() * e(SIG_START_ROW)) * t.clone());
        builder.assert_zero_ext(x(fr.clone() * e(RESCUE_ROWS)) * (t - g64 * sb));
        for i in 0..8 {
            builder.assert_zero(
                fr.clone() * e(COMMIT_OUT_ROW) * (ry(i) - pv[public::OFF_COMMITMENT + i].clone()),
            );
            builder.assert_zero(
                fr.clone() * e(NULL_OUT_ROW) * (ry(i) - pv[public::OFF_NULLIFIER + i].clone()),
            );
        }
    }
}
