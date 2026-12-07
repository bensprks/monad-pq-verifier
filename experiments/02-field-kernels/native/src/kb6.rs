//! KoalaBear⁶ = KoalaBear[X]/(X^6 - X - 18). Plonky3 has no degree-6
//! KoalaBear extension (p - 1 = 2^24 * 127 admits no binomial X^6 - c), so
//! this is the experiment's own schoolbook implementation on top of Plonky3's
//! base field. It is not tuned the way Plonky3's own extensions are
//! (no delayed reduction), so its times are an upper bound.

use std::sync::OnceLock;

use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear;

pub const C: u32 = 18; // X^6 = X + C

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Kb6(pub [KoalaBear; 6]);

impl Kb6 {
    pub const ONE: Kb6 = Kb6([
        KoalaBear::ONE,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
    ]);

    #[inline(always)]
    pub fn mul(self, o: Kb6) -> Kb6 {
        let (a, b) = (self.0, o.0);
        let mut c = [KoalaBear::ZERO; 11];
        for i in 0..6 {
            for j in 0..6 {
                c[i + j] += a[i] * b[j];
            }
        }
        // X^(6+k) = X^(k+1) + C X^k, from the top down.
        let k18 = KoalaBear::from_u32(C);
        for k in (0..5).rev() {
            let t = c[6 + k];
            c[k + 1] += t;
            c[k] += t * k18;
        }
        Kb6([c[0], c[1], c[2], c[3], c[4], c[5]])
    }

    #[inline(always)]
    pub fn add(self, o: Kb6) -> Kb6 {
        Kb6(core::array::from_fn(|k| self.0[k] + o.0[k]))
    }

    fn pow_u64(self, mut e: u64) -> Kb6 {
        let (mut r, mut b) = (Kb6::ONE, self);
        while e > 0 {
            if e & 1 == 1 {
                r = r.mul(b);
            }
            b = b.mul(b);
            e >>= 1;
        }
        r
    }

    /// Frobenius a -> a^p as a linear map: row j is X^(j p).
    fn frob_matrix() -> &'static [[KoalaBear; 6]; 6] {
        static M: OnceLock<[[KoalaBear; 6]; 6]> = OnceLock::new();
        M.get_or_init(|| {
            let mut x = [KoalaBear::ZERO; 6];
            x[1] = KoalaBear::ONE;
            let xp = Kb6(x).pow_u64(0x7f00_0001);
            let mut rows = [[KoalaBear::ZERO; 6]; 6];
            let mut cur = Kb6::ONE;
            for row in rows.iter_mut() {
                *row = cur.0;
                cur = cur.mul(xp);
            }
            rows
        })
    }

    #[inline(always)]
    pub fn frobenius(self) -> Kb6 {
        let m = Self::frob_matrix();
        let mut r = [KoalaBear::ZERO; 6];
        for j in 0..6 {
            for k in 0..6 {
                r[k] += self.0[j] * m[j][k];
            }
        }
        Kb6(r)
    }

    /// a^-1 = a^(p + ... + p^5) / N(a), with N(a) = a^(1 + p + ... + p^5)
    /// in the base field.
    #[inline(always)]
    pub fn inverse(self) -> Kb6 {
        let mut cur = self.frobenius();
        let mut r = cur;
        for _ in 0..4 {
            cur = cur.frobenius();
            r = r.mul(cur);
        }
        let n = self.mul(r).0[0].inverse();
        Kb6(core::array::from_fn(|k| r.0[k] * n))
    }
}

pub fn selfcheck() {
    let a = Kb6(core::array::from_fn(|k| KoalaBear::from_u32(3 + 7 * k as u32)));
    let mut f = a;
    for _ in 0..6 {
        f = f.frobenius();
    }
    assert_eq!(f, a, "kb6: Frobenius^6 must be the identity");
    assert_eq!(a.mul(a.inverse()), Kb6::ONE, "kb6: inverse");
    // Reduction rule: X * X^5 = X + C.
    let mut x = [KoalaBear::ZERO; 6];
    x[1] = KoalaBear::ONE;
    let mut x5 = [KoalaBear::ZERO; 6];
    x5[5] = KoalaBear::ONE;
    let mut want = [KoalaBear::ZERO; 6];
    want[0] = KoalaBear::from_u32(C);
    want[1] = KoalaBear::ONE;
    assert_eq!(Kb6(x).mul(Kb6(x5)), Kb6(want), "kb6: X^6 = X + C");
}
