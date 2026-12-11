//! A row-by-row constraint checker for AIRs with a challenge (aux) phase: evaluates every
//! constraint on concrete rows and reports which ones fail, by index in evaluation order and by the
//! source location of the call that emitted it. For tests and debugging, not for proving.

use p3_air::{Air, AirBuilder, ExtensionBuilder, PermutationAirBuilder, RowWindow};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use crate::aux_stark::AuxAir;
use crate::{EF, F};

/// Row-by-row builder that records the index and caller location of each failing constraint.
pub struct Checker<'a> {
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
    next_index: usize,
    failures: Vec<String>,
}

impl Checker<'_> {
    /// Records constraint `#index`, failing or not; failures read `#index at file:line`.
    #[track_caller]
    fn check(&mut self, ok: bool) {
        let index = self.next_index;
        self.next_index += 1;
        if !ok {
            self.fail(index);
        }
    }

    #[track_caller]
    fn fail(&mut self, index: usize) {
        let at = std::panic::Location::caller();
        self.failures
            .push(format!("#{index} at {}:{}", at.file(), at.line()));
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
    #[track_caller]
    fn assert_zero<I: Into<F>>(&mut self, x: I) {
        let ok = x.into() == F::ZERO;
        self.check(ok);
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
    #[track_caller]
    fn assert_zero_ext<I: Into<EF>>(&mut self, x: I) {
        let ok = x.into() == EF::ZERO;
        self.check(ok);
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

/// Every failing constraint of `air` on `rows`, as `(row, "#index at file:line")`, at most `max`.
/// The aux trace is given, so a test can mutate the main trace against an honest aux trace.
pub fn failures<A>(
    air: &A,
    main: &RowMajorMatrix<F>,
    aux: &RowMajorMatrix<EF>,
    pv: &[F],
    challenges: &[EF],
    rows: impl IntoIterator<Item = usize>,
    max: usize,
) -> Vec<(usize, String)>
where
    A: AuxAir<F, EF> + for<'a> Air<Checker<'a>>,
{
    let Ok(cv) = air.challenge_values(pv, challenges) else {
        return vec![(0, "public inputs: non-canonical".into())];
    };
    let h = main.height();
    let (w, aw) = (main.width(), aux.width());
    let periodic = air.periodic_columns();
    let mut out = Vec::new();
    for i in rows {
        let n = (i + 1) % h;
        let mut b = Checker {
            local: &main.values[i * w..(i + 1) * w],
            next: &main.values[n * w..(n + 1) * w],
            aux_local: &aux.values[i * aw..(i + 1) * aw],
            aux_next: &aux.values[n * aw..(n + 1) * aw],
            pv,
            periodic: periodic.iter().map(|c| c[i % c.len()]).collect(),
            challenges,
            cv: &cv,
            first: F::from_bool(i == 0),
            last: F::from_bool(i == h - 1),
            transition: F::from_bool(i != h - 1),
            next_index: 0,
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

/// [`failures`] over every row, with the aux trace generated from `main`.
pub fn all_failures<A>(
    air: &A,
    main: &RowMajorMatrix<F>,
    pv: &[F],
    challenges: &[EF],
    max: usize,
) -> Vec<(usize, String)>
where
    A: AuxAir<F, EF> + for<'a> Air<Checker<'a>>,
{
    if air.challenge_values(pv, challenges).is_err() {
        return vec![(0, "public inputs: non-canonical".into())];
    }
    let aux = air.generate_aux_trace(main, pv, challenges);
    failures(air, main, &aux, pv, challenges, 0..main.height(), max)
}
