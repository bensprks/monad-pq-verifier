//! Experiment 02, client side: single-thread native (or WASM) time of one
//! multiplication, addition and inversion in every candidate field.
//!
//! Each figure is the best of several timed runs of a loop:
//! - `mul_latency`: x = x * y, a dependent chain (what a sequential verifier
//!   or a Horner evaluation sees);
//! - `mul_throughput`: 8 independent chains interleaved (what an NTT or a
//!   batch of independent products sees, scalar code, no SIMD packing);
//! - `add_latency`: x = x + y;
//! - `inv_latency`: x = (x + y)^-1.
//!
//! Prints one JSON object on stdout. No result depends on timing for its
//! correctness: every field is also checked (x * x^-1 = 1).

use std::hint::black_box;
use std::time::Instant;

use ark_ff::fields::{Fp192, MontBackend, MontConfig};
use ark_ff::{Field as ArkField, PrimeField as _};
use p3_baby_bear::BabyBear;
use p3_binary_field::Ghash128;
use p3_field::extension::{
    BinomialExtensionField, CubicTrinomialExtensionField, QuinticTrinomialExtensionField,
};
use p3_field::{BasedVectorSpace, Field as P3Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_koala_bear::KoalaBear;
use p3_mersenne_31::{Mersenne31, QM31};

mod kb6;

/// P191 = 2^191 - 193 * 2^96 + 1, the 24-byte NTT-friendly prime of this
/// experiment (two-adicity 96; 3 is a quadratic non-residue).
#[derive(MontConfig)]
#[modulus = "3138550867693340381917894696312797842798160566678034841601"]
#[generator = "3"]
pub struct P191Config;
pub type P191 = Fp192<MontBackend<P191Config, 3>>;

type Bn254Fr = ark_bn254::Fr;

/// A deterministic stream of 64-bit words (SplitMix64).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

trait Elem: Copy + PartialEq {
    fn sample(r: &mut Rng) -> Self;
    fn m(self, o: Self) -> Self;
    fn a(self, o: Self) -> Self;
    fn i(self) -> Self;
    fn one() -> Self;
}

macro_rules! p3_ext {
    ($t:ty, $base:ty) => {
        impl Elem for $t {
            fn sample(r: &mut Rng) -> Self {
                <$t as BasedVectorSpace<$base>>::from_basis_coefficients_fn(|_| {
                    <$base>::from_u64(r.next() % <$base>::ORDER_U64)
                })
            }
            #[inline(always)]
            fn m(self, o: Self) -> Self {
                self * o
            }
            #[inline(always)]
            fn a(self, o: Self) -> Self {
                self + o
            }
            #[inline(always)]
            fn i(self) -> Self {
                self.inverse()
            }
            fn one() -> Self {
                <$t>::ONE
            }
        }
    };
}

p3_ext!(BinomialExtensionField<KoalaBear, 4>, KoalaBear);
p3_ext!(QuinticTrinomialExtensionField<KoalaBear>, KoalaBear);
p3_ext!(BinomialExtensionField<KoalaBear, 8>, KoalaBear);
p3_ext!(BinomialExtensionField<BabyBear, 4>, BabyBear);
p3_ext!(BinomialExtensionField<BabyBear, 5>, BabyBear);
p3_ext!(BinomialExtensionField<Goldilocks, 2>, Goldilocks);
p3_ext!(CubicTrinomialExtensionField<Goldilocks>, Goldilocks);
p3_ext!(QM31, Mersenne31);
p3_ext!(KoalaBear, KoalaBear);

macro_rules! ark_prime {
    ($t:ty) => {
        impl Elem for $t {
            fn sample(r: &mut Rng) -> Self {
                let bytes: Vec<u8> = (0..8).flat_map(|_| r.next().to_le_bytes()).collect();
                <$t>::from_le_bytes_mod_order(&bytes)
            }
            #[inline(always)]
            fn m(self, o: Self) -> Self {
                self * o
            }
            #[inline(always)]
            fn a(self, o: Self) -> Self {
                self + o
            }
            #[inline(always)]
            fn i(self) -> Self {
                ArkField::inverse(&self).expect("nonzero")
            }
            fn one() -> Self {
                <$t as ArkField>::ONE
            }
        }
    };
}

ark_prime!(P191);
ark_prime!(Bn254Fr);

impl Elem for kb6::Kb6 {
    fn sample(r: &mut Rng) -> Self {
        kb6::Kb6(core::array::from_fn(|_| {
            KoalaBear::from_u64(r.next() % KoalaBear::ORDER_U64)
        }))
    }
    #[inline(always)]
    fn m(self, o: Self) -> Self {
        self.mul(o)
    }
    #[inline(always)]
    fn a(self, o: Self) -> Self {
        self.add(o)
    }
    #[inline(always)]
    fn i(self) -> Self {
        self.inverse()
    }
    fn one() -> Self {
        kb6::Kb6::ONE
    }
}

impl Elem for Ghash128 {
    fn sample(r: &mut Rng) -> Self {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&r.next().to_le_bytes());
        b[8..].copy_from_slice(&r.next().to_le_bytes());
        Ghash128::from_le_bytes(b)
    }
    #[inline(always)]
    fn m(self, o: Self) -> Self {
        self * o
    }
    #[inline(always)]
    fn a(self, o: Self) -> Self {
        self + o
    }
    #[inline(always)]
    fn i(self) -> Self {
        P3Field::inverse(&self)
    }
    fn one() -> Self {
        Ghash128::ONE
    }
}

/// Best-of-`runs` nanoseconds per operation of `f`, which performs `ops`
/// operations. The iteration count grows until one run takes >= 50 ms.
fn time<F: FnMut(u64) -> u64>(mut f: F, ops_per_iter: u64, runs: usize) -> f64 {
    let mut iters = 1u64;
    loop {
        let t = Instant::now();
        black_box(f(iters));
        if t.elapsed().as_secs_f64() >= 0.05 {
            break;
        }
        iters *= 2;
        // A loop the compiler collapsed would never reach 50 ms.
        assert!(iters < 1 << 36, "timed loop does not scale with its length");
    }
    let mut best = f64::INFINITY;
    for _ in 0..runs {
        let t = Instant::now();
        black_box(f(iters));
        let ns = t.elapsed().as_nanos() as f64 / (iters * ops_per_iter) as f64;
        best = best.min(ns);
    }
    best
}

fn digest<E: Elem>(x: E) -> u64 {
    // Opaque use of a value, so the loops cannot be removed.
    let p = &x as *const E as *const u8;
    let n = std::mem::size_of::<E>().min(8);
    let mut b = [0u8; 8];
    for (k, v) in b.iter_mut().enumerate().take(n) {
        *v = unsafe { *p.add(k) };
    }
    u64::from_le_bytes(b)
}

fn bench<E: Elem>(name: &str, runs: usize) -> String {
    let mut r = Rng(0x5eed_0000 ^ name.len() as u64);
    let x0 = E::sample(&mut r);
    let y = E::sample(&mut r);
    let xs: Vec<E> = (0..8).map(|_| E::sample(&mut r)).collect();

    // Correctness: x * x^-1 == 1.
    for _ in 0..16 {
        let x = E::sample(&mut r);
        assert!(x.m(x.i()) == E::one(), "{name}: inverse check failed");
    }

    eprintln!("{name}: start");
    let mul_latency = time(
        |n| {
            let (mut x, y) = (black_box(x0), black_box(y));
            for _ in 0..n {
                x = x.m(y);
            }
            digest(x)
        },
        1,
        runs,
    );
    eprintln!("{name}: mul_latency {mul_latency:.2} ns");
    let mul_throughput = time(
        |n| {
            let y = black_box(y);
            let mut v: [E; 8] = core::array::from_fn(|k| black_box(xs[k]));
            for _ in 0..n {
                for e in v.iter_mut() {
                    *e = e.m(y);
                }
            }
            v.iter().map(|e| digest(*e)).fold(0, |a, b| a ^ b)
        },
        8,
        runs,
    );
    // Adding one fixed y n times can be folded (XOR in GF(2^128) cancels in
    // pairs), so the addend cycles through 16 opaque values instead; the loads
    // are off the dependency chain.
    let ys: [E; 16] = core::array::from_fn(|_| E::sample(&mut r));
    eprintln!("{name}: mul_throughput {mul_throughput:.2} ns");
    let add_latency = time(
        |n| {
            let ys = black_box(ys);
            let mut x = black_box(x0);
            for k in 0..n {
                x = x.a(ys[(k & 15) as usize]);
            }
            digest(x)
        },
        1,
        runs,
    );
    eprintln!("{name}: add_latency {add_latency:.2} ns");
    let inv_latency = time(
        |n| {
            let (mut x, y) = (black_box(x0), black_box(y));
            for _ in 0..n {
                x = x.a(y).i();
            }
            digest(x)
        },
        1,
        runs,
    );
    format!(
        "\"{name}\": {{\"mul_latency_ns\": {mul_latency:.3}, \"mul_throughput_ns\": {mul_throughput:.3}, \"add_latency_ns\": {add_latency:.3}, \"inv_latency_ns\": {inv_latency:.3}, \"elem_size_bytes\": {}}}",
        std::mem::size_of::<E>()
    )
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(7);
    // 0x7fffffffffffffff_ffffff3f00000000_0000000000000001 = 2^191 - 193 * 2^96 + 1.
    assert_eq!(
        P191::MODULUS.0,
        [0x0000_0000_0000_0001, 0xffff_ff3f_0000_0000, 0x7fff_ffff_ffff_ffff],
        "P191 modulus"
    );
    kb6::selfcheck();
    let only = std::env::var("FIELDS").ok();
    let want = |n: &str| only.as_deref().map_or(true, |o| o.split(',').any(|x| x == n));
    let rows = [
        want("kb4").then(|| bench::<BinomialExtensionField<KoalaBear, 4>>("kb4", runs)),
        want("kb5").then(|| bench::<QuinticTrinomialExtensionField<KoalaBear>>("kb5", runs)),
        want("kb6").then(|| bench::<kb6::Kb6>("kb6", runs)),
        want("kb8").then(|| bench::<BinomialExtensionField<KoalaBear, 8>>("kb8", runs)),
        want("bb4").then(|| bench::<BinomialExtensionField<BabyBear, 4>>("bb4", runs)),
        want("bb5").then(|| bench::<BinomialExtensionField<BabyBear, 5>>("bb5", runs)),
        want("gl2").then(|| bench::<BinomialExtensionField<Goldilocks, 2>>("gl2", runs)),
        want("gl3").then(|| bench::<CubicTrinomialExtensionField<Goldilocks>>("gl3", runs)),
        want("m31_4").then(|| bench::<QM31>("m31_4", runs)),
        want("p191").then(|| bench::<P191>("p191", runs)),
        want("bn254").then(|| bench::<Bn254Fr>("bn254", runs)),
        want("gf2_128").then(|| bench::<Ghash128>("gf2_128", runs)),
        want("koalabear_base").then(|| bench::<KoalaBear>("koalabear_base", runs)),
    ];
    println!(
        "{{\"target\": \"{}\", \"runs\": {runs}, \"fields\": {{{}}}}}",
        std::env::consts::ARCH,
        rows.into_iter().flatten().collect::<Vec<_>>().join(", ")
    );
}
