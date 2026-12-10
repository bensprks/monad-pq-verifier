use p3_air::{Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, RowWindow};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::fixtures::{FIXTURES, Fixture, fixture};
use super::layout::*;
use super::parser::State;
use super::*;
use crate::aux_stark::AuxAir;
use crate::{EF, F};

/// Row-by-row debug builder that records the source line of each failing constraint.
struct Checker<'a> {
    local: &'a [F],
    next: &'a [F],
    aux_local: &'a [EF],
    aux_next: &'a [EF],
    pv: &'a [F],
    periodic: Vec<F>,
    challenges: &'a [EF],
    cv: &'a [EF],
    first: F,
    last: F,
    transition: F,
    failures: Vec<String>,
}

impl Checker<'_> {
    #[track_caller]
    fn fail(&mut self) {
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let line = bt
            .lines()
            .find(|l| l.contains("dkim_email/air.rs") || l.contains("sha256/chip.rs"))
            .unwrap_or("?")
            .trim()
            .to_string();
        self.failures.push(line);
    }
}

impl<'a> AirBuilder for Checker<'a> {
    type F = F;
    type Expr = F;
    type Var = F;
    type PreprocessedWindow = RowWindow<'a, F>;
    type MainWindow = RowWindow<'a, F>;
    type PublicVar = F;
    type PeriodicVar = F;

    fn main(&self) -> Self::MainWindow {
        RowWindow::from_two_rows(self.local, self.next)
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        unimplemented!()
    }
    fn is_first_row(&self) -> F {
        self.first
    }
    fn is_last_row(&self) -> F {
        self.last
    }
    fn is_transition(&self) -> F {
        self.transition
    }
    fn assert_zero<I: Into<F>>(&mut self, x: I) {
        if x.into() != F::ZERO {
            self.fail();
        }
    }
    fn public_values(&self) -> &[F] {
        self.pv
    }
    fn periodic_values(&self) -> &[F] {
        &self.periodic
    }
}

impl ExtensionBuilder for Checker<'_> {
    type EF = EF;
    type ExprEF = EF;
    type VarEF = EF;
    fn assert_zero_ext<I: Into<EF>>(&mut self, x: I) {
        if x.into() != EF::ZERO {
            self.fail();
        }
    }
}

impl<'a> PermutationAirBuilder for Checker<'a> {
    type MP = RowWindow<'a, EF>;
    type RandomVar = EF;
    type PermutationVar = EF;
    fn permutation(&self) -> Self::MP {
        RowWindow::from_two_rows(self.aux_local, self.aux_next)
    }
    fn permutation_randomness(&self) -> &[EF] {
        self.challenges
    }
    fn permutation_values(&self) -> &[EF] {
        self.cv
    }
}

/// Every failing constraint as `(row, source line)`, at most `max`.
pub fn failures(main: &RowMajorMatrix<F>, pv: &[F], max: usize) -> Vec<(usize, String)> {
    let air = DkimAir::new();
    let challenges = [
        EF::from_basis_coefficients_fn(|i| F::from_u32(1_234_567 + 7 * i as u32)),
        EF::from_basis_coefficients_fn(|i| F::from_u32(89_101_112 + 13 * i as u32)),
    ];
    let cv = air.challenge_values(pv, &challenges);
    let aux = air.generate_aux_trace(main, pv, &challenges);
    let h = main.height();
    let periodic = air.periodic_columns();
    let mut out = Vec::new();
    for i in 0..h {
        let n = (i + 1) % h;
        let mut b = Checker {
            local: main.row_slice(i).unwrap().to_vec().leak(),
            next: main.row_slice(n).unwrap().to_vec().leak(),
            aux_local: aux.row_slice(i).unwrap().to_vec().leak(),
            aux_next: aux.row_slice(n).unwrap().to_vec().leak(),
            pv,
            periodic: periodic.iter().map(|c| c[i % c.len()]).collect(),
            challenges: &challenges,
            cv: &cv,
            first: F::from_bool(i == 0),
            last: F::from_bool(i == h - 1),
            transition: F::from_bool(i != h - 1),
            failures: Vec::new(),
        };
        air.eval(&mut b);
        for f in b.failures {
            out.push((i, f));
            if out.len() >= max {
                return out;
            }
        }
    }
    out
}

#[test]
fn fixtures_match_mze_dkim_public_inputs() {
    for (name, bytes) in FIXTURES {
        let f = fixture(bytes);
        let d = derive(&f.input).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(d.public_inputs, f.public_inputs, "{name}");
    }
}

#[test]
fn honest_traces_satisfy_every_constraint() {
    for (name, bytes) in FIXTURES {
        let f = fixture(bytes);
        let (main, pv) = main_trace(&f.input).unwrap();
        let fails = failures(&main, &pv, 20);
        assert!(fails.is_empty(), "{name}: {fails:#?}");
    }
}

fn honest(k: usize) -> (Fixture, RowMajorMatrix<F>, Vec<F>) {
    let f = fixture(FIXTURES[k].1);
    let (main, pv) = main_trace(&f.input).unwrap();
    (f, main, pv)
}

fn assert_rejects(main: &RowMajorMatrix<F>, pv: &[F], what: &str) {
    assert!(!failures(main, pv, 1).is_empty(), "{what} was accepted");
}

fn rows_where(main: &RowMajorMatrix<F>, pred: impl Fn(&[F]) -> bool) -> Vec<usize> {
    (0..main.height())
        .filter(|&i| pred(&main.values[i * WIDTH..(i + 1) * WIDTH]))
        .collect()
}

#[test]
fn rejects_public_input_mutations() {
    let (_, main, pv) = honest(0);
    for (what, idx) in [
        ("modulus limb", public::OFF_MODULUS + 100),
        ("domain byte", public::OFF_DOMAIN + 1),
        ("domain length", public::OFF_DOMAIN),
        ("selector byte", public::OFF_SELECTOR + 2),
        ("commitment", public::OFF_COMMITMENT + 3),
        ("command hash", public::OFF_COMMAND + 5),
        ("nullifier", public::OFF_NULLIFIER + 7),
    ] {
        let mut bad = pv.clone();
        bad[idx] += F::ONE;
        assert_rejects(&main, &bad, what);
    }
}

#[test]
fn rejects_witness_mutations() {
    let (f, main, pv) = honest(0);
    let set = |cells: &[(usize, usize, F)]| {
        let mut m = main.clone();
        for &(row, col, v) in cells {
            m.values[row * WIDTH + col] = v;
        }
        m
    };
    let ph = rows_where(&main, |r| r[PH] == F::ONE);
    // A header byte flip (class bits kept consistent with the new byte).
    let r = ph[200];
    let b = main.values[r * WIDTH + BYTE].as_canonical_u32() as u8 ^ 1;
    let mut cells = vec![(r, BYTE, F::from_u8(b))];
    for k in 0..parser::NUM_CLASS_BITS {
        cells.push((r, IND + k, F::from_u32((parser::class_bits(b) >> k) & 1)));
    }
    assert_rejects(&set(&cells), &pv, "header byte flip");
    // The From colon treated as an unread field: no From address is bound.
    let from_colon = rows_where(&main, |r| r[AI] == F::ONE)[0];
    let mut m = set(&[(from_colon, AI, F::ZERO)]);
    for row in from_colon + 1..ph[ph.iter().position(|&x| x == from_colon).unwrap() + 1] + 1 {
        m.values[row * WIDTH + STATE + State::AngleDisplay as usize] = F::ZERO;
        m.values[row * WIDTH + STATE + State::OtherValue as usize] = F::ONE;
    }
    assert_rejects(&m, &pv, "From skipped");
    // Bad padding: the 0x80 byte replaced.
    let endr = rows_where(&main, |r| r[ENDR] == F::ONE && r[FH] == F::ONE)[0];
    assert_rejects(&set(&[(endr, BYTE, F::from_u8(0x81))]), &pv, "padding byte");
    // A wrong signature limb in the RSA check.
    let ks = rows_where(&main, |r| r[KS] == F::ONE)[10];
    assert_rejects(
        &set(&[(ks, X + 11, -main.values[ks * WIDTH + X + 11])]),
        &pv,
        "signature bit",
    );
    // A Rescue lane.
    let fr = rows_where(&main, |r| r[RG] == F::ONE)[20];
    assert_rejects(
        &set(&[(fr, RX + 3, main.values[fr * WIDTH + RX + 3] + F::ONE)]),
        &pv,
        "rescue lane",
    );
    // A non-boolean carry bit in a squaring.
    let kq = rows_where(&main, |r| r[KQ] == F::ONE)[5];
    assert_rejects(&set(&[(kq, X + 30, F::ZERO)]), &pv, "carry sign");
    let _ = f;
}

fn edit(h: &[u8], from: &str, to: &str) -> Vec<u8> {
    let s = String::from_utf8(h.to_vec()).unwrap();
    assert!(s.contains(from));
    s.replacen(from, to, 1).into_bytes()
}

#[test]
fn parser_rejects_policy_violations() {
    let f = fixture(FIXTURES[0].1);
    let h = &f.input.header;
    for (what, bad) in [
        (
            "duplicate From",
            edit(h, "date:", "from:mallory@evil.test\r\ndate:"),
        ),
        (
            "duplicate Subject",
            edit(h, "date:", "subject:other\r\ndate:"),
        ),
        ("l= tag", edit(h, " h=", " l=5; h=")),
        ("second d= tag", edit(h, " h=", " d=evil.test; h=")),
        (
            "c=simple/simple",
            edit(h, "c=relaxed/relaxed", "c=simple/simple"),
        ),
        ("no Subject", edit(h, "subject:", "x-subject:")),
        ("From not first-class", edit(h, "from:", "x-from:")),
        (
            "two addresses",
            edit(h, "<Alice@Example.com>", "<a@example.com>, <b@example.com>"),
        ),
        ("trailing field", [h.as_slice(), b"\r\nx:y"].concat()),
    ] {
        let mut input = f.input.clone();
        input.header = bad;
        assert!(derive(&input).is_err(), "{what} accepted");
    }
    // d= that differs from the From domain (also fails the signature, but is rejected first).
    let mut input = f.input.clone();
    input.header = edit(h, "d=example.com", "d=other.test");
    assert_eq!(derive(&input).unwrap_err(), "From domain differs from d=");
}
