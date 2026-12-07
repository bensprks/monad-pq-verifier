//! Bit-level R1CS for the `keccak-xN` statement (workloads/keccak-xN.md).
//!
//! Our own construction. Every variable is a bit; every coefficient is an
//! integer of absolute value below 2^30, so the system is the same over the
//! integers and over KoalaBear (p = 2^31 - 2^24 + 1) for boolean assignments.
//!
//! Per round (state bits given as an integer sum `a + t + k` whose parity is
//! the bit: `a` the previous chi input, `t` the previous chi product, `k` the
//! iota constant):
//!
//! * theta, D:  one witness bit `D[x][z]` per column bit, checked by
//!   `(2*C[x-1][z]) * C[x+1][z-1] = C[x-1][z] + C[x+1][z-1] - D[x][z]`.
//! * theta, A': `A' = parity(a + t + D) (+ k)`: one witness bit and two
//!   constraints (`A'` boolean, `(s - A')(s - A' - 2) = 0` with `s = a + t + D`).
//! * theta, C:  the column parity is recomputed from the theta *output*:
//!   `C[x] = parity(sum_y A'[x][y] + D[x])` (six bits, two carry bits).
//!   This holds because `xor_y (S_y xor D) xor D = xor_y S_y`; it lets the
//!   prover commit 2 carry bits per column bit instead of 3, and the
//!   constraint on `D` closes the loop, so `D` is forced to be theta's `D`.
//! * rho, pi:   free rewiring of bit indices.
//! * chi:       one product per bit, `t = (1 - b) * c`; the xor with `a` is
//!   never materialised: it is folded into the next round's parity sums.
//! * iota:      a constant added to the parity sums of lane 0.
//!
//! Round 0 works on the padded message directly (constant lanes cost nothing).
//! Round 23 computes theta only for the five lanes that feed output row 0 and
//! chi only for the four digest lanes, then materialises the 256 digest bits.

use keccak_xn::{Instance, DIGEST_LANES, MSG_LANES, PAD_LANE, STATE_LANES};
use p3_field::PrimeCharacteristicRing;
use spartan_whir::{engine::F, R1csShape, SparseMatEntry, SparseMatrix};

/// Column code of the constant 1 while building (remapped at the end).
pub const ONE: u32 = u32::MAX;
/// Column codes `IO_BASE + j` stand for public input `j` while building.
pub const IO_BASE: u32 = 0x8000_0000;
/// Public inputs: the root as sixteen 16-bit limbs (lane j, limb q at 4j + q).
pub const NUM_IO: usize = 16;

/// Keccak-f[1600] rotation offsets, indexed by lane `x + 5y`.
pub const ROT: [u32; 25] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

/// Keccak-f[1600] round constants.
pub const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Limbs used to compare a 64-bit lane against another one: each limb's
/// signed difference stays below 2^30 < p, so a zero sum forces bit equality.
const SELECT_LIMBS: [(usize, usize); 3] = [(0, 30), (30, 60), (60, 64)];

/// A boolean-valued term: a constant, a witness bit, or its complement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bit {
    Const(bool),
    Var(u32),
    Not(u32),
}

const LC_CAP: usize = 32;

/// Small linear combination kept on the stack: `k + sum c_i * v_i`.
#[derive(Clone, Copy)]
pub struct Lc {
    k: i64,
    n: usize,
    t: [(u32, i64); LC_CAP],
}

impl Lc {
    pub const fn zero() -> Self {
        Self { k: 0, n: 0, t: [(0, 0); LC_CAP] }
    }
    pub fn konst(k: i64) -> Self {
        let mut lc = Self::zero();
        lc.k = k;
        lc
    }
    pub fn var(v: u32) -> Self {
        let mut lc = Self::zero();
        lc.add_var(v, 1);
        lc
    }
    pub fn bit(b: Bit) -> Self {
        let mut lc = Self::zero();
        lc.add_bit(b, 1);
        lc
    }
    pub fn add_var(&mut self, v: u32, c: i64) {
        if v == ONE {
            self.k += c;
            return;
        }
        for i in 0..self.n {
            if self.t[i].0 == v {
                self.t[i].1 += c;
                return;
            }
        }
        assert!(self.n < LC_CAP, "linear combination too long");
        self.t[self.n] = (v, c);
        self.n += 1;
    }
    pub fn add_bit(&mut self, b: Bit, c: i64) {
        match b {
            Bit::Const(true) => self.k += c,
            Bit::Const(false) => {}
            Bit::Var(v) => self.add_var(v, c),
            Bit::Not(v) => {
                self.k += c;
                self.add_var(v, -c);
            }
        }
    }
    pub fn add_lc(&mut self, o: &Lc, c: i64) {
        self.k += c * o.k;
        for &(v, oc) in o.terms() {
            self.add_var(v, c * oc);
        }
    }
    pub fn scaled(&self, c: i64) -> Self {
        let mut out = *self;
        out.k *= c;
        for t in out.t[..out.n].iter_mut() {
            t.1 *= c;
        }
        out
    }
    pub fn terms(&self) -> &[(u32, i64)] {
        &self.t[..self.n]
    }
}

/// Borrowed view of a linear combination of any length.
#[derive(Clone, Copy)]
pub struct LcRef<'a> {
    pub k: i64,
    pub t: &'a [(u32, i64)],
}

impl<'a> From<&'a Lc> for LcRef<'a> {
    fn from(lc: &'a Lc) -> Self {
        Self { k: lc.k, t: lc.terms() }
    }
}

/// Constraint categories for the breakdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cat {
    MsgBool,
    ThetaC,
    ThetaD,
    ThetaXor,
    Chi,
    Digest,
    Selector,
    Chaining,
    Root,
}

pub const CATS: [(Cat, &str); 9] = [
    (Cat::MsgBool, "message bits booleanity"),
    (Cat::ThetaC, "theta column parity C (carry bits)"),
    (Cat::ThetaD, "theta D = C[x-1] xor rot(C[x+1])"),
    (Cat::ThetaXor, "theta output A' = state xor D (incl. iota constant)"),
    (Cat::Chi, "chi product t = (1-b)*c"),
    (Cat::Digest, "digest bits (last chi xor + iota)"),
    (Cat::Selector, "one-hot position selector (C3)"),
    (Cat::Chaining, "selected lanes = previous digest (C4)"),
    (Cat::Root, "last digest = public root (C5)"),
];

#[derive(Clone, Copy, Debug, Default)]
pub struct CatStats {
    pub constraints: usize,
    pub vars: usize,
    pub nnz: usize,
}

fn cat_index(cat: Cat) -> usize {
    CATS.iter().position(|(c, _)| *c == cat).unwrap()
}

/// R1CS builder that computes the witness while it records the constraints.
pub struct Builder {
    /// Record matrix entries (false: witness generation only).
    record: bool,
    /// Check every constraint against the witness as it is added.
    check: bool,
    pub w: Vec<u8>,
    pub io: Vec<u32>,
    pub a: Vec<SparseMatEntry<F>>,
    pub b: Vec<SparseMatEntry<F>>,
    pub c: Vec<SparseMatEntry<F>>,
    pub rows: usize,
    pub stats: [CatStats; CATS.len()],
}

impl Builder {
    pub fn new(record: bool, check: bool) -> Self {
        Self {
            record,
            check,
            w: Vec::new(),
            io: Vec::new(),
            a: Vec::new(),
            b: Vec::new(),
            c: Vec::new(),
            rows: 0,
            stats: [CatStats::default(); CATS.len()],
        }
    }

    fn val(&self, v: u32) -> i64 {
        if v >= IO_BASE {
            self.io[(v - IO_BASE) as usize] as i64
        } else {
            self.w[v as usize] as i64
        }
    }

    pub fn eval<'a>(&self, lc: impl Into<LcRef<'a>>) -> i64 {
        let lc = lc.into();
        lc.k + lc.t.iter().map(|&(v, c)| c * self.val(v)).sum::<i64>()
    }

    pub fn bit_val(&self, b: Bit) -> u8 {
        match b {
            Bit::Const(x) => x as u8,
            Bit::Var(v) => self.w[v as usize],
            Bit::Not(v) => 1 - self.w[v as usize],
        }
    }

    fn alloc(&mut self, value: u8, cat: Cat) -> u32 {
        debug_assert!(value <= 1);
        self.stats[cat_index(cat)].vars += 1;
        self.w.push(value);
        (self.w.len() - 1) as u32
    }

    /// Appends one row of a matrix, sorted by final column (witness bits, then
    /// the constant, then public inputs). Rows are appended in order, so every
    /// matrix ends up strictly sorted by (row, column) with no zero values,
    /// which lets spartan-whir hash the relation without re-sorting it.
    fn push_entries(out: &mut Vec<SparseMatEntry<F>>, row: usize, lc: LcRef) -> usize {
        let start = out.len();
        for &(v, c) in lc.t {
            if c != 0 {
                out.push(SparseMatEntry { row, col: v as usize, val: field(c) });
            }
        }
        if lc.k != 0 {
            out.push(SparseMatEntry { row, col: ONE as usize, val: field(lc.k) });
        }
        out[start..].sort_unstable_by_key(|e| col_order(e.col as u32));
        out.len() - start
    }

    /// Adds the constraint `a * b = c`.
    pub fn enforce<'x, 'y, 'z>(
        &mut self,
        a: impl Into<LcRef<'x>>,
        b: impl Into<LcRef<'y>>,
        c: impl Into<LcRef<'z>>,
        cat: Cat,
    ) {
        let (a, b, c) = (a.into(), b.into(), c.into());
        if self.check {
            let (va, vb, vc) = (self.eval(a), self.eval(b), self.eval(c));
            assert_eq!(
                (va as i128) * (vb as i128),
                vc as i128,
                "constraint {} ({cat:?}) not satisfied",
                self.rows
            );
        }
        let row = self.rows;
        self.rows += 1;
        let s = &mut self.stats[cat_index(cat)];
        s.constraints += 1;
        if self.record {
            s.nnz += Self::push_entries(&mut self.a, row, a)
                + Self::push_entries(&mut self.b, row, b)
                + Self::push_entries(&mut self.c, row, c);
        }
    }

    /// Fresh witness bit with a booleanity constraint.
    fn bool_var(&mut self, value: u8, cat: Cat) -> u32 {
        let v = self.alloc(value, cat);
        let mut vm1 = Lc::var(v);
        vm1.k = -1;
        self.enforce(&Lc::var(v), &vm1, &Lc::zero(), cat);
        v
    }

    /// `out = x xor y` for boolean-valued `x`, `y`: `(2x) * y = x + y - out`.
    fn xor2(&mut self, x: &Lc, y: &Lc, cat: Cat) -> u32 {
        let value = (self.eval(x) ^ self.eval(y)) as u8;
        let out = self.alloc(value, cat);
        let mut rhs = *x;
        rhs.add_lc(y, 1);
        rhs.add_var(out, -1);
        self.enforce(&x.scaled(2), y, &rhs, cat);
        out
    }

    /// `t = (1 - b) * c`.
    fn and_not(&mut self, b: Bit, c: Bit, cat: Cat) -> u32 {
        let value = (1 - self.bit_val(b)) * self.bit_val(c);
        let t = self.alloc(value, cat);
        let mut nb = Lc::konst(1);
        nb.add_bit(b, -1);
        self.enforce(&nb, &Lc::bit(c), &Lc::var(t), cat);
        t
    }

    /// `out = parity(s) xor kappa` for a sum `s` of three boolean-valued terms,
    /// as a fresh bit: `out` boolean and `(s - P)(s - P - 2) = 0`, where `P` is
    /// `out` or `1 - out`.
    fn parity3(&mut self, s: &Lc, kappa: bool, cat: Cat) -> u32 {
        let sv = self.eval(s);
        debug_assert!((0..=3).contains(&sv));
        let value = ((sv & 1) as u8) ^ kappa as u8;
        let out = self.alloc(value, cat);
        let mut om1 = Lc::var(out);
        om1.k = -1;
        self.enforce(&Lc::var(out), &om1, &Lc::zero(), cat);
        // d = s - P
        let mut d = *s;
        if kappa {
            d.k -= 1;
            d.add_var(out, 1);
        } else {
            d.add_var(out, -1);
        }
        let mut dm2 = d;
        dm2.k -= 2;
        self.enforce(&d, &dm2, &Lc::zero(), cat);
        out
    }

    /// `parity(s) xor kappa` as a linear combination, for a sum `s` of `n`
    /// boolean-valued terms: `s = c + 2 * sum 2^i k_i` with carry bits `k_i`
    /// and `c` constrained boolean.
    fn parity_lc(&mut self, s: &Lc, n: u32, kappa: bool, cat: Cat) -> Lc {
        let sv = self.eval(s);
        debug_assert!(sv >= 0 && sv <= n as i64);
        let half = (n / 2) as u64;
        let carries = 64 - half.leading_zeros();
        let k = (sv >> 1) as u64;
        let mut c = *s;
        for i in 0..carries {
            let ki = self.bool_var(((k >> i) & 1) as u8, cat);
            c.add_var(ki, -(2i64 << i));
        }
        let mut cm1 = c;
        cm1.k -= 1;
        self.enforce(&c, &cm1, &Lc::zero(), cat);
        if kappa {
            let mut out = Lc::konst(1);
            out.add_lc(&c, -1);
            out
        } else {
            c
        }
    }

    /// Fresh message bit (booleanity enforced).
    fn msg_bit(&mut self, value: u8) -> u32 {
        self.bool_var(value, Cat::MsgBool)
    }

    /// One Keccak-f[1600] permutation on the padded block of `msg`.
    /// Returns the 256 digest bits (lanes 0..4 of the output).
    pub fn permutation(&mut self, msg: &[[Bit; 64]; MSG_LANES]) -> [[Bit; 64]; DIGEST_LANES] {
        // ---- Round 0: input = padded block (constants for lanes 16..25).
        let mut s0 = [[Bit::Const(false); 64]; STATE_LANES];
        s0[..MSG_LANES].copy_from_slice(msg);
        for z in 0..64 {
            s0[MSG_LANES][z] = Bit::Const((PAD_LANE >> z) & 1 == 1);
        }
        // theta: C as linear combinations, from the input bits.
        let mut cl = [[Lc::zero(); 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                let mut s = Lc::zero();
                let mut n = 0;
                let mut kappa = false;
                for y in 0..5 {
                    match s0[x + 5 * y][z] {
                        Bit::Const(b) => kappa ^= b,
                        bit => {
                            s.add_bit(bit, 1);
                            n += 1;
                        }
                    }
                }
                cl[x][z] = self.parity_lc(&s, n, kappa, Cat::ThetaC);
            }
        }
        let mut d = [[0u32; 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                let c1 = cl[(x + 4) % 5][z];
                let c2 = cl[(x + 1) % 5][(z + 63) % 64];
                d[x][z] = self.xor2(&c1, &c2, Cat::ThetaD);
            }
        }
        let mut ap = [[Bit::Const(false); 64]; STATE_LANES];
        for l in 0..STATE_LANES {
            let x = l % 5;
            for z in 0..64 {
                ap[l][z] = match s0[l][z] {
                    Bit::Const(false) => Bit::Var(d[x][z]),
                    Bit::Const(true) => Bit::Not(d[x][z]),
                    bit => Bit::Var(self.xor2(&Lc::bit(bit), &Lc::var(d[x][z]), Cat::ThetaXor)),
                };
            }
        }
        let (mut a, mut t) = self.rho_pi_chi(&ap);
        let mut kappa_lane0 = RC[0];

        // ---- Rounds 1..=22: theta via the column parity of its own output.
        for _round in 1..23 {
            // True state bits, to place D.
            let mut cbits = [[0u8; 64]; 5];
            for l in 0..STATE_LANES {
                for z in 0..64 {
                    let k = if l == 0 { ((kappa_lane0 >> z) & 1) as u8 } else { 0 };
                    cbits[l % 5][z] ^= self.bit_val(a[l][z]) ^ self.w[t[l][z] as usize] ^ k;
                }
            }
            let mut d = [[0u32; 64]; 5];
            for x in 0..5 {
                for z in 0..64 {
                    let v = cbits[(x + 4) % 5][z] ^ cbits[(x + 1) % 5][(z + 63) % 64];
                    d[x][z] = self.alloc(v, Cat::ThetaD);
                }
            }
            let mut ap = [[Bit::Const(false); 64]; STATE_LANES];
            for l in 0..STATE_LANES {
                for z in 0..64 {
                    let mut s = Lc::bit(a[l][z]);
                    s.add_var(t[l][z], 1);
                    s.add_var(d[l % 5][z], 1);
                    let kappa = l == 0 && (kappa_lane0 >> z) & 1 == 1;
                    ap[l][z] = Bit::Var(self.parity3(&s, kappa, Cat::ThetaXor));
                }
            }
            let mut cl = [[Lc::zero(); 64]; 5];
            for x in 0..5 {
                for z in 0..64 {
                    let mut s = Lc::var(d[x][z]);
                    for y in 0..5 {
                        s.add_bit(ap[x + 5 * y][z], 1);
                    }
                    cl[x][z] = self.parity_lc(&s, 6, false, Cat::ThetaC);
                }
            }
            for x in 0..5 {
                for z in 0..64 {
                    let c1 = cl[(x + 4) % 5][z];
                    let c2 = cl[(x + 1) % 5][(z + 63) % 64];
                    let mut rhs = c1;
                    rhs.add_lc(&c2, 1);
                    rhs.add_var(d[x][z], -1);
                    self.enforce(&c1.scaled(2), &c2, &rhs, Cat::ThetaD);
                }
            }
            (a, t) = self.rho_pi_chi(&ap);
            kappa_lane0 = RC[_round];
        }

        // ---- Round 23: only the five lanes feeding output row 0.
        let mut cl = [[Lc::zero(); 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                let mut s = Lc::zero();
                for y in 0..5 {
                    s.add_bit(a[x + 5 * y][z], 1);
                    s.add_var(t[x + 5 * y][z], 1);
                }
                let kappa = x == 0 && (kappa_lane0 >> z) & 1 == 1;
                cl[x][z] = self.parity_lc(&s, 10, kappa, Cat::ThetaC);
            }
        }
        let mut d = [[0u32; 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                let c1 = cl[(x + 4) % 5][z];
                let c2 = cl[(x + 1) % 5][(z + 63) % 64];
                d[x][z] = self.xor2(&c1, &c2, Cat::ThetaD);
            }
        }
        // Row 0 of pi's output: B[x][0] = rot(A'[x][x]).
        let mut row0 = [[Bit::Const(false); 64]; 5];
        for x in 0..5 {
            let l = x + 5 * x;
            let mut lane = [Bit::Const(false); 64];
            for z in 0..64 {
                let mut s = Lc::bit(a[l][z]);
                s.add_var(t[l][z], 1);
                s.add_var(d[x][z], 1);
                let kappa = l == 0 && (kappa_lane0 >> z) & 1 == 1;
                lane[z] = Bit::Var(self.parity3(&s, kappa, Cat::ThetaXor));
            }
            for z in 0..64 {
                row0[x][z] = lane[(z + 64 - ROT[l] as usize) % 64];
            }
        }
        let mut digest = [[Bit::Const(false); 64]; DIGEST_LANES];
        for x in 0..DIGEST_LANES {
            for z in 0..64 {
                let tv = self.and_not(row0[(x + 1) % 5][z], row0[(x + 2) % 5][z], Cat::Chi);
                let o = self.xor2(&Lc::bit(row0[x][z]), &Lc::var(tv), Cat::Digest);
                let flip = x == 0 && (RC[23] >> z) & 1 == 1;
                digest[x][z] = if flip { Bit::Not(o) } else { Bit::Var(o) };
            }
        }
        digest
    }

    /// rho and pi (rewiring), then chi's product for every bit.
    /// Returns, per lane of the round output, the chi input `a` and product `t`.
    #[allow(clippy::type_complexity)]
    fn rho_pi_chi(
        &mut self,
        ap: &[[Bit; 64]; STATE_LANES],
    ) -> ([[Bit; 64]; STATE_LANES], [[u32; 64]; STATE_LANES]) {
        let mut bl = [[Bit::Const(false); 64]; STATE_LANES];
        for x in 0..5 {
            for y in 0..5 {
                let src = x + 5 * y;
                let dst = y + 5 * ((2 * x + 3 * y) % 5);
                for z in 0..64 {
                    bl[dst][z] = ap[src][(z + 64 - ROT[src] as usize) % 64];
                }
            }
        }
        let mut t = [[0u32; 64]; STATE_LANES];
        for y in 0..5 {
            for x in 0..5 {
                for z in 0..64 {
                    let b = bl[(x + 1) % 5 + 5 * y][z];
                    let c = bl[(x + 2) % 5 + 5 * y][z];
                    t[x + 5 * y][z] = self.and_not(b, c, Cat::Chi);
                }
            }
        }
        (bl, t)
    }

    /// Converts the recorded entries into an `R1csShape` with the layout
    /// `[W | 1 | X]` that spartan-whir expects.
    pub fn into_shape(self) -> (R1csShape<F>, Vec<F>, Vec<F>, [CatStats; CATS.len()]) {
        let num_vars = self.w.len();
        let num_cols = num_vars + 1 + NUM_IO;
        let remap = |mut entries: Vec<SparseMatEntry<F>>| {
            for e in entries.iter_mut() {
                let code = e.col as u32;
                if code == ONE {
                    e.col = num_vars;
                } else if code >= IO_BASE {
                    e.col = num_vars + 1 + (code - IO_BASE) as usize;
                }
            }
            SparseMatrix { num_rows: self.rows, num_cols, entries }
        };
        let shape = R1csShape {
            num_cons: self.rows,
            num_vars,
            num_io: NUM_IO,
            a: remap(self.a),
            b: remap(self.b),
            c: remap(self.c),
        };
        let w = self.w.iter().map(|&b| F::from_u8(b)).collect();
        let io = self.io.iter().map(|&x| F::from_u32(x)).collect();
        (shape, w, io, self.stats)
    }
}

/// Sort key matching the final column layout `[W | 1 | X]`.
fn col_order(code: u32) -> u64 {
    if code == ONE {
        IO_BASE as u64
    } else if code >= IO_BASE {
        IO_BASE as u64 + 1 + (code - IO_BASE) as u64
    } else {
        code as u64
    }
}

fn field(c: i64) -> F {
    if c >= 0 {
        F::from_u64(c as u64)
    } else {
        -F::from_u64(c.unsigned_abs())
    }
}

/// Totals for one permutation and for the wiring, measured by building them.
#[derive(Clone, Debug)]
pub struct Counts {
    pub per_permutation: [CatStats; CATS.len()],
}

/// Builds the full keccak-xN statement: C1 (N permutations), C2 (padding and
/// capacity as constants), C3 (one-hot selectors), C4 (selected lanes equal the
/// previous digest), C5 (last digest equals the public root).
pub fn build_keccak_xn(inst: &Instance, record: bool, check: bool) -> Builder {
    let mut bld = Builder::new(record, check);
    if record {
        // Rough reservation: ~1.1M entries per permutation over the three matrices.
        let per = 400_000 * inst.n;
        bld.a.reserve(per);
        bld.b.reserve(per);
        bld.c.reserve(per);
    }
    bld.w.reserve(100_000 * inst.n);
    // Public root limbs come first so constraints can refer to them.
    for j in 0..DIGEST_LANES {
        for q in 0..4 {
            bld.io.push(((inst.root[j] >> (16 * q)) & 0xFFFF) as u32);
        }
    }
    let mut prev: Option<[[Bit; 64]; DIGEST_LANES]> = None;
    for i in 0..inst.n {
        let mut msg = [[Bit::Const(false); 64]; MSG_LANES];
        for (lane, bits) in msg.iter_mut().enumerate() {
            for (z, bit) in bits.iter_mut().enumerate() {
                *bit = Bit::Var(bld.msg_bit(((inst.inputs[i][lane] >> z) & 1) as u8));
            }
        }
        if let Some(d) = prev {
            // C3: one-hot selector, booleanity and sum.
            let p = inst.positions[i] as usize;
            let mut sel = [0u32; 4];
            for (q, s) in sel.iter_mut().enumerate() {
                *s = bld.bool_var((q == p) as u8, Cat::Selector);
            }
            let mut sum = Lc::zero();
            for &s in &sel {
                sum.add_var(s, 1);
            }
            bld.enforce(&sum, &Lc::konst(1), &Lc::konst(1), Cat::Selector);
            // C4: sel_q * (S_i[4q + j] - d_{i-1}[j]) = 0, limb by limb.
            let mut buf: Vec<(u32, i64)> = Vec::with_capacity(64);
            for (q, &s) in sel.iter().enumerate() {
                for j in 0..DIGEST_LANES {
                    for &(lo, hi) in &SELECT_LIMBS {
                        buf.clear();
                        let mut k = 0i64;
                        for z in lo..hi {
                            let w = 1i64 << (z - lo);
                            add_bit_term(&mut buf, &mut k, msg[4 * q + j][z], w);
                            add_bit_term(&mut buf, &mut k, d[j][z], -w);
                        }
                        let rhs = LcRef { k, t: &buf };
                        bld.enforce(&Lc::var(s), rhs, &Lc::zero(), Cat::Chaining);
                    }
                }
            }
        }
        let digest = bld.permutation(&msg);
        prev = Some(digest);
    }
    // C5: the last digest equals the public root, 16 bits at a time.
    let d = prev.expect("N >= 1");
    let mut buf: Vec<(u32, i64)> = Vec::with_capacity(16);
    for j in 0..DIGEST_LANES {
        for q in 0..4 {
            buf.clear();
            let mut k = 0i64;
            for z in 0..16 {
                add_bit_term(&mut buf, &mut k, d[j][16 * q + z], 1i64 << z);
            }
            let lhs = LcRef { k, t: &buf };
            bld.enforce(lhs, &Lc::konst(1), &Lc::var(IO_BASE + (4 * j + q) as u32), Cat::Root);
        }
    }
    bld
}

fn add_bit_term(buf: &mut Vec<(u32, i64)>, k: &mut i64, b: Bit, c: i64) {
    match b {
        Bit::Const(true) => *k += c,
        Bit::Const(false) => {}
        Bit::Var(v) => buf.push((v, c)),
        Bit::Not(v) => {
            *k += c;
            buf.push((v, -c));
        }
    }
}

/// Checks `Az * Bz = Cz` over KoalaBear for `z = (w, 1, io)`; returns the
/// first failing row.
pub fn first_unsatisfied(shape: &R1csShape<F>, w: &[F], io: &[F]) -> Option<usize> {
    let mut z = Vec::with_capacity(shape.num_vars + 1 + shape.num_io);
    z.extend_from_slice(w);
    z.push(F::ONE);
    z.extend_from_slice(io);
    let mul = |m: &SparseMatrix<F>| {
        let mut out = vec![F::ZERO; m.num_rows];
        for e in &m.entries {
            out[e.row] += e.val * z[e.col];
        }
        out
    };
    let (az, bz, cz) = (mul(&shape.a), mul(&shape.b), mul(&shape.c));
    (0..shape.num_cons).find(|&r| az[r] * bz[r] != cz[r])
}

#[cfg(test)]
mod tests {
    use super::*;
    use keccak_xn::{generate, permute, DEFAULT_SEED};

    /// Plain u64 Keccak-f[1600] from the tables above, to check them.
    fn reference_permute(s: &[u64; 25]) -> [u64; 25] {
        let mut a = *s;
        for rc in RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    a[x + 5 * y] ^= d;
                }
            }
            let mut b = [0u64; 25];
            for x in 0..5 {
                for y in 0..5 {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
                }
            }
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] =
                        b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
                }
            }
            a[0] ^= rc;
        }
        a
    }

    #[test]
    fn tables_match_keccak_crate() {
        let inst = generate(3, DEFAULT_SEED);
        for s in &inst.inputs {
            assert_eq!(reference_permute(s), permute(s));
        }
    }

    fn digest_lanes(b: &Builder, d: &[[Bit; 64]; DIGEST_LANES]) -> [u64; DIGEST_LANES] {
        let mut out = [0u64; DIGEST_LANES];
        for j in 0..DIGEST_LANES {
            for z in 0..64 {
                out[j] |= (b.bit_val(d[j][z]) as u64) << z;
            }
        }
        out
    }

    #[test]
    fn circuit_digest_matches_keccak() {
        let inst = generate(2, DEFAULT_SEED);
        for i in 0..2 {
            let mut b = Builder::new(false, true);
            let mut msg = [[Bit::Const(false); 64]; MSG_LANES];
            for lane in 0..MSG_LANES {
                for z in 0..64 {
                    msg[lane][z] = Bit::Var(b.msg_bit(((inst.inputs[i][lane] >> z) & 1) as u8));
                }
            }
            let d = b.permutation(&msg);
            assert_eq!(digest_lanes(&b, &d), keccak_xn::digest(&inst.outputs[i]));
        }
    }

    #[test]
    fn honest_witness_satisfies_full_statement() {
        for n in [1, 2, 4] {
            let inst = generate(n, DEFAULT_SEED);
            let bld = build_keccak_xn(&inst, true, true);
            let (shape, w, io, _) = bld.into_shape();
            shape.validate().unwrap();
            assert_eq!(first_unsatisfied(&shape, &w, &io), None);
        }
    }

    fn built(n: usize) -> (R1csShape<F>, Vec<F>, Vec<F>, Instance) {
        let inst = generate(n, DEFAULT_SEED);
        let bld = build_keccak_xn(&inst, true, false);
        let (shape, w, io, _) = bld.into_shape();
        (shape, w, io, inst)
    }

    #[test]
    fn flipped_state_bits_are_rejected() {
        let (shape, w, io, _) = built(3);
        // Flip bits spread over the witness: message bits, theta, chi, digests.
        for idx in [0usize, 777, 1500, 5_000, 20_000, 50_000, 95_000, w.len() - 1] {
            let mut bad = w.clone();
            bad[idx] = F::ONE - bad[idx];
            assert!(first_unsatisfied(&shape, &bad, &io).is_some(), "flip at {idx} accepted");
        }
    }

    #[test]
    fn wrong_position_is_rejected() {
        let (shape, _, _, inst) = built(4);
        // Rebuild with a wrong position for node 2: lanes no longer match.
        let mut bad = inst.clone();
        bad.positions[2] = (bad.positions[2] + 1) % 4;
        let bld = build_keccak_xn(&bad, true, false);
        let (shape2, w2, io2, _) = bld.into_shape();
        assert_eq!(shape2, shape, "the relation does not depend on the witness");
        assert!(first_unsatisfied(&shape, &w2, &io2).is_some());
    }

    #[test]
    fn broken_chaining_and_wrong_root_are_rejected() {
        let (shape, _, io, inst) = built(4);
        let mut bad = inst.clone();
        bad.inputs[2][4 * bad.positions[2] as usize] ^= 1;
        let bld = build_keccak_xn(&bad, true, false);
        let (_, w2, io2, _) = bld.into_shape();
        assert!(first_unsatisfied(&shape, &w2, &io2).is_some());

        let (_, w, _, _) = built(4);
        let mut bad_io = io.clone();
        bad_io[5] += F::ONE;
        assert!(first_unsatisfied(&shape, &w, &bad_io).is_some());
    }

    #[test]
    fn witness_only_mode_matches() {
        let inst = generate(2, DEFAULT_SEED);
        let full = build_keccak_xn(&inst, true, false);
        let wit = build_keccak_xn(&inst, false, false);
        assert_eq!(full.w, wit.w);
        assert_eq!(full.rows, wit.rows);
    }

    #[test]
    fn matrices_are_strictly_sorted_without_zeros() {
        let inst = generate(2, DEFAULT_SEED);
        let (shape, _, _, _) = build_keccak_xn(&inst, true, false).into_shape();
        for m in [&shape.a, &shape.b, &shape.c] {
            assert!(m.entries.iter().all(|e| e.val != F::ZERO));
            assert!(m
                .entries
                .windows(2)
                .all(|p| (p[0].row, p[0].col) < (p[1].row, p[1].col)));
        }
    }
}
