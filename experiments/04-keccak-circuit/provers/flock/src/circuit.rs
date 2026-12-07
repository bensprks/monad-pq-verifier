//! keccak-xN as one Flock Boolean circuit: N Keccak-f[1600] permutations, their padding, the private
//! position selection that chains each digest into the next input, and the public root.
//!
//! Flock proves a batch of identical, independent instances; it has no constraint between instances.
//! The chain therefore lives inside one instance (a batch of one), where wiring is just wire reuse.
//!
//! Layout of the instance (Flock packs ports first, then the constant, then one slot per product):
//!
//! - input port 0: N x 16 message lanes (the leaf block, then each node's 16 free lanes),
//! - input port 1: 2 position bits for each node i >= 1 (`p_i = b0 + 2 b1`),
//! - output port 0: the 256-bit root, made public by the statement.

use keccak_xn::{DIGEST_LANES, Instance, MSG_LANES, PAD_LANE, STATE_LANES};
use p3_flock::{Builder, Circuit, Wire};

/// A 64-bit lane as wires, bit 0 first.
pub type Lane = Vec<Wire>;

/// Gate counts the builder does not report itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct GateCounts {
    /// XOR gates (uncommitted linear combinations).
    pub xor: usize,
    /// Products (committed rows), counted as the builder makes them.
    pub ands: usize,
    /// Products the position selection and the chaining add.
    pub wiring_ands: usize,
    /// Input bits with a gate (message lanes and position bits).
    pub free_inputs: usize,
}

/// The builder with an XOR counter.
struct B {
    c: Builder,
    counts: GateCounts,
}

impl B {
    fn xor(&mut self, x: Wire, y: Wire) -> Wire {
        if !x.is_zero() && !y.is_zero() {
            self.counts.xor += 1;
        }
        self.c.xor(x, y)
    }

    fn not(&mut self, x: Wire) -> Wire {
        let one = self.c.one();
        self.xor(x, one)
    }

    fn and(&mut self, x: Wire, y: Wire) -> Wire {
        // The builder makes no row when an operand is a constant.
        let one = self.c.one();
        if !x.is_zero() && !y.is_zero() && x != one && y != one {
            self.counts.ands += 1;
        }
        self.c.and(x, y)
    }

    fn xor_lane(&mut self, x: &[Wire], y: &[Wire]) -> Lane {
        x.iter().zip(y).map(|(&a, &b)| self.xor(a, b)).collect()
    }

    fn literal(&self, value: u64) -> Lane {
        let one = self.c.one();
        (0..64)
            .map(|i| {
                if (value >> i) & 1 == 1 {
                    one
                } else {
                    Wire::ZERO
                }
            })
            .collect()
    }
}

/// `x` rotated left by `r` bits (wire renaming, free).
fn rotl(x: &[Wire], r: usize) -> Lane {
    let n = x.len();
    (0..n).map(|i| x[(i + n - r % n) % n]).collect()
}

/// The 24 iota constants, from the LFSR of FIPS 202 Algorithm 5.
pub fn round_constants() -> [u64; 24] {
    let mut r: u8 = 1;
    let mut out = [0u64; 24];
    for rc in out.iter_mut() {
        for j in 0..7 {
            if r & 1 == 1 {
                *rc ^= 1u64 << ((1 << j) - 1);
            }
            r = if r & 0x80 != 0 {
                (r << 1) ^ 0x71
            } else {
                r << 1
            };
        }
    }
    out
}

/// The rho offset of lane `x + 5 y`, from the walk of FIPS 202 Algorithm 2.
pub fn rho_offsets() -> [usize; 25] {
    let mut out = [0usize; 25];
    let (mut x, mut y) = (1usize, 0usize);
    for t in 0..24 {
        out[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64;
        (x, y) = (y, (2 * x + 3 * y) % 5);
    }
    out
}

/// Keccak-f[1600] on wires, all 24 rounds. Only chi's 1600 products per round are committed.
fn keccak_f(b: &mut B, state: [Lane; STATE_LANES]) -> [Lane; STATE_LANES] {
    let rc = round_constants();
    let rho = rho_offsets();
    let mut a = state;
    for &k in &rc {
        // Theta.
        let col: Vec<Lane> = (0..5)
            .map(|x| {
                let mut p = a[x].clone();
                for y in 1..5 {
                    p = b.xor_lane(&p, &a[x + 5 * y]);
                }
                p
            })
            .collect();
        for x in 0..5 {
            let d = b.xor_lane(&col[(x + 4) % 5], &rotl(&col[(x + 1) % 5], 1));
            for y in 0..5 {
                a[x + 5 * y] = b.xor_lane(&a[x + 5 * y], &d);
            }
        }
        // Rho and pi: B[y, 2x + 3y] = rot(A[x, y], r[x, y]).
        let mut p: [Lane; STATE_LANES] = core::array::from_fn(|_| Vec::new());
        for x in 0..5 {
            for y in 0..5 {
                p[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(&a[x + 5 * y], rho[x + 5 * y]);
            }
        }
        // Chi: A[x, y] = B[x, y] ^ (!B[x+1, y] & B[x+2, y]), one product per bit.
        for y in 0..5 {
            for x in 0..5 {
                let lane: Lane = (0..64)
                    .map(|i| {
                        let n1 = b.not(p[(x + 1) % 5 + 5 * y][i]);
                        let t = b.and(n1, p[(x + 2) % 5 + 5 * y][i]);
                        b.xor(p[x + 5 * y][i], t)
                    })
                    .collect();
                a[x + 5 * y] = lane;
            }
        }
        // Iota.
        let k = b.literal(k);
        a[0] = b.xor_lane(&a[0], &k);
    }
    a
}

/// The keccak-xN circuit for `n` nodes, with its gate counts.
pub fn build(n: usize) -> (Circuit, GateCounts) {
    assert!(n >= 1);
    let msg_bits = 64 * MSG_LANES * n;
    let pos_bits = 2 * (n - 1);
    let mut b = B {
        c: Builder::new(&[msg_bits, pos_bits], &[64 * DIGEST_LANES]),
        counts: GateCounts::default(),
    };
    let msg: Vec<Wire> = b.c.input(0).to_vec();
    let pos: Vec<Wire> = b.c.input(1).to_vec();
    let pad = b.literal(PAD_LANE);
    b.counts.free_inputs = msg_bits + pos_bits;

    let mut digest: Option<Vec<Lane>> = None;
    for i in 0..n {
        let free: Vec<Lane> = (0..MSG_LANES)
            .map(|l| msg[64 * (MSG_LANES * i + l)..][..64].to_vec())
            .collect();
        let mut state: [Lane; STATE_LANES] = core::array::from_fn(|_| vec![Wire::ZERO; 64]);
        match &digest {
            // C1 leaf: the 16 message lanes are free.
            None => state[..MSG_LANES].clone_from_slice(&free),
            // C3 + C4: a one-hot selector from two position bits (one product), then lanes
            // 4q..4q+3 = sel_q ? d_{i-1} : free, one product per bit.
            Some(d) => {
                let (b0, b1) = (pos[2 * (i - 1)], pos[2 * (i - 1) + 1]);
                let ands_before = b.counts.ands;
                let both = b.and(b0, b1);
                let s1 = b.xor(b0, both);
                let s2 = b.xor(b1, both);
                let either = b.xor(b0, b1);
                let any = b.xor(either, both);
                let s0 = b.not(any);
                let sel = [s0, s1, s2, both];
                for (q, &s) in sel.iter().enumerate() {
                    for j in 0..DIGEST_LANES {
                        let lane = 4 * q + j;
                        state[lane] = (0..64)
                            .map(|bit| {
                                let (x, y) = (d[j][bit], free[lane][bit]);
                                let diff = b.xor(x, y);
                                let picked = b.and(s, diff);
                                b.xor(picked, y)
                            })
                            .collect();
                    }
                }
                b.counts.wiring_ands += b.counts.ands - ands_before;
            }
        }
        // C2: padding lane and zero capacity are constants (structural, no row).
        state[MSG_LANES] = pad.clone();
        let out = keccak_f(&mut b, state);
        digest = Some(out[..DIGEST_LANES].to_vec());
    }
    // C5: the last digest is the output port the statement makes public.
    let root = digest.expect("n >= 1");
    for (j, lane) in root.iter().enumerate() {
        for (bit, &w) in lane.iter().enumerate() {
            b.c.output(0, 64 * j + bit, w);
        }
    }
    let counts = b.counts;
    (b.c.finish(), counts)
}

/// Input words of the circuit for one witness: port 0's message lanes, then port 1's position bits.
pub fn input_words(inst: &Instance) -> Vec<u64> {
    let n = inst.n;
    let pos_words = (2 * (n - 1)).div_ceil(64);
    let mut words = vec![0u64; MSG_LANES * n + pos_words];
    for i in 0..n {
        words[MSG_LANES * i..MSG_LANES * (i + 1)].copy_from_slice(&inst.inputs[i][..MSG_LANES]);
        if i > 0 {
            let p = u64::from(inst.positions[i]);
            let bit = 2 * (i - 1);
            words[MSG_LANES * n + bit / 64] |= (p & 3) << (bit % 64);
        }
    }
    words
}
