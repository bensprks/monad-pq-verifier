// keccak-xN (workloads/keccak-xN.md): N Keccak-f[1600] permutations chained
// along a private 4-ary Merkle path, with a public Keccak-256 root.
//
// ProveKit (worldfnd/provekit 893f6d58) does not lower Noir's KECCAKF1600
// blackbox to R1CS (noir_to_r1cs.rs panics with "Other black box function"),
// so the permutation is written out here. Each 64-bit lane is two u32 halves:
// Noir turns u32 `^` and `&` into AND/XOR blackbox calls, which ProveKit lowers
// to byte-wise LogUp lookups in one combined 2^16-entry AND/XOR table. A
// rotation splits each half with an unconstrained hint and range-checks the
// two parts (RANGE blackbox, also LogUp in ProveKit); this costs ~7% fewer
// constraints and witnesses per permutation than Noir's `<<`/`>>`, which split
// every half twice and add truncation checks.

// Lane 16 of every input state: Keccak-256 padding of a 128-byte message
// (0x8000000000000001, little-endian halves).
global PAD_LO: u32 = 0x00000001;
global PAD_HI: u32 = 0x80000000;

// ι round constants, low and high halves.
global RC_LO: [u32; 24] = [
    0x00000001, 0x00008082, 0x0000808A, 0x80008000, 0x0000808B, 0x80000001,
    0x80008081, 0x00008009, 0x0000008A, 0x00000088, 0x80008009, 0x8000000A,
    0x8000808B, 0x0000008B, 0x00008089, 0x00008003, 0x00008002, 0x00000080,
    0x0000800A, 0x8000000A, 0x80008081, 0x00008080, 0x80000001, 0x80008008,
];
global RC_HI: [u32; 24] = [
    0x00000000, 0x00000000, 0x80000000, 0x80000000, 0x00000000, 0x00000000,
    0x80000000, 0x80000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000,
    0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x00000000, 0x80000000,
];

pub struct Lane {
    pub lo: u32,
    pub hi: u32,
}

impl Lane {
    fn xor(self, o: Self) -> Self {
        Lane { lo: self.lo ^ o.lo, hi: self.hi ^ o.hi }
    }

    // (!self) & o
    fn andn(self, o: Self) -> Self {
        Lane { lo: !self.lo & o.lo, hi: !self.hi & o.hi }
    }

    // Rotation by 32.
    fn swap(self) -> Self {
        Lane { lo: self.hi, hi: self.lo }
    }

    // Rotate left by K in 1..=31. Each half is split at bit 32 - K by a hint;
    // the parts are range-checked to K and 32 - K bits and recomposed, and the
    // rotated halves are pinned by linear equations in those parts. Every
    // rotated lane feeds an AND/XOR lookup, which range-checks it again.
    fn rotl<let K: u32>(self) -> Self {
        // Safety: every hint output is constrained below.
        let (lo_top, lo_bot, hi_top, hi_bot, rlo, rhi) = unsafe { rot_hint(self.lo, self.hi, K) };
        (lo_top as Field).assert_max_bit_size::<K>();
        (hi_top as Field).assert_max_bit_size::<K>();
        (lo_bot as Field).assert_max_bit_size::<32 - K>();
        (hi_bot as Field).assert_max_bit_size::<32 - K>();
        let split = (1 << (32 - K)) as Field;
        let shift = (1 << K) as Field;
        assert(self.lo as Field == (lo_top as Field) * split + (lo_bot as Field));
        assert(self.hi as Field == (hi_top as Field) * split + (hi_bot as Field));
        assert(rlo as Field == (lo_bot as Field) * shift + (hi_top as Field));
        assert(rhi as Field == (hi_bot as Field) * shift + (lo_top as Field));
        Lane { lo: rlo, hi: rhi }
    }

    // The 64-bit lane value as a field element (lo + 2^32 hi); injective
    // because both halves are u32.
    fn to_field(self) -> Field {
        (self.lo as Field) + (self.hi as Field) * 4294967296
    }
}

// Top and bottom parts of each half split at bit 32 - k, and the rotated halves.
unconstrained fn rot_hint(lo: u32, hi: u32, k: u32) -> (u32, u32, u32, u32, u32, u32) {
    let s = 32 - k;
    let mask = (1 << s) - 1;
    let (lo_top, lo_bot, hi_top, hi_bot) = (lo >> s, lo & mask, hi >> s, hi & mask);
    (lo_top, lo_bot, hi_top, hi_bot, (lo_bot << k) | hi_top, (hi_bot << k) | lo_top)
}

// ρ then π: B[y, 2x + 3y] = rotl(A[x, y], r[x, y]), i.e. lane x + 5y goes to
// lane y + 5((2x + 3y) mod 5). Written out so that each offset is a
// compile-time generic; offsets above 32 swap the halves first.
fn rho_pi(a: [Lane; 25]) -> [Lane; 25] {
    let mut b: [Lane; 25] = [Lane { lo: 0, hi: 0 }; 25];
    b[0] = a[0];
    b[10] = a[1].rotl::<1>();
    b[20] = a[2].swap().rotl::<30>(); // 62
    b[5] = a[3].rotl::<28>();
    b[15] = a[4].rotl::<27>();
    b[16] = a[5].swap().rotl::<4>(); // 36
    b[1] = a[6].swap().rotl::<12>(); // 44
    b[11] = a[7].rotl::<6>();
    b[21] = a[8].swap().rotl::<23>(); // 55
    b[6] = a[9].rotl::<20>();
    b[7] = a[10].rotl::<3>();
    b[17] = a[11].rotl::<10>();
    b[2] = a[12].swap().rotl::<11>(); // 43
    b[12] = a[13].rotl::<25>();
    b[22] = a[14].swap().rotl::<7>(); // 39
    b[23] = a[15].swap().rotl::<9>(); // 41
    b[8] = a[16].swap().rotl::<13>(); // 45
    b[18] = a[17].rotl::<15>();
    b[3] = a[18].rotl::<21>();
    b[13] = a[19].rotl::<8>();
    b[14] = a[20].rotl::<18>();
    b[24] = a[21].rotl::<2>();
    b[9] = a[22].swap().rotl::<29>(); // 61
    b[19] = a[23].swap().rotl::<24>(); // 56
    b[4] = a[24].rotl::<14>();
    b
}

// Keccak-f[1600], all 24 rounds (θ, ρ, π, χ, ι).
pub fn keccakf1600(state: [Lane; 25]) -> [Lane; 25] {
    let mut a = state;
    for round in 0..24 {
        // θ
        let mut c: [Lane; 5] = [Lane { lo: 0, hi: 0 }; 5];
        for x in 0..5 {
            c[x] = a[x].xor(a[x + 5]).xor(a[x + 10]).xor(a[x + 15]).xor(a[x + 20]);
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5].xor(c[(x + 1) % 5].rotl::<1>());
            for y in 0..5 {
                a[x + 5 * y] = a[x + 5 * y].xor(d);
            }
        }
        // ρ and π
        let b = rho_pi(a);
        // χ
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y].xor(b[(x + 1) % 5 + 5 * y].andn(b[(x + 2) % 5 + 5 * y]));
            }
        }
        // ι
        a[0] = a[0].xor(Lane { lo: RC_LO[round], hi: RC_HI[round] });
    }
    a
}

// The relation of keccak-xN.
//
// msgs[i] holds lanes 0..15 of node i's input state as 32 u32 halves
// (lo, hi, lo, hi, ...). sel[i - 1] is node i's one-hot child position.
// root is the public digest as four 64-bit lanes.
pub fn keccak_xn<let N: u32, let M: u32>(msgs: [[u32; 32]; N], sel: [[bool; 4]; M], root: [u64; 4]) {
    std::static_assert(M + 1 == N, "sel must have N - 1 entries");
    let mut digest: [Lane; 4] = [Lane { lo: 0, hi: 0 }; 4];
    for i in 0..N {
        // C2: lanes 0..15 are the private message, lane 16 the padding
        // constant, lanes 17..24 (capacity) zero.
        let mut s: [Lane; 25] = [Lane { lo: 0, hi: 0 }; 25];
        for k in 0..16 {
            s[k] = Lane { lo: msgs[i][2 * k], hi: msgs[i][2 * k + 1] };
        }
        s[16] = Lane { lo: PAD_LO, hi: PAD_HI };

        if i > 0 {
            // C3: one-hot selector (booleanity comes from the bool type).
            let p = sel[i - 1];
            assert((p[0] as Field) + (p[1] as Field) + (p[2] as Field) + (p[3] as Field) == 1);
            // C4: sel_p * (S_i[4p + j] - d_{i-1}[j]) = 0.
            for q in 0..4 {
                for j in 0..4 {
                    let diff = s[4 * q + j].to_field() - digest[j].to_field();
                    std::as_witness(diff);
                    assert((p[q] as Field) * diff == 0);
                }
            }
        }

        // C1: the permutation. Digest = lanes 0..3 of the output.
        let o = keccakf1600(s);
        for j in 0..4 {
            digest[j] = o[j];
        }
    }
    // C5: the last digest is the public root.
    for j in 0..4 {
        assert(digest[j].to_field() == root[j] as Field);
    }
}
