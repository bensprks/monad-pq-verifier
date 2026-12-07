//! Reference witness for the `keccak-xN` workload (see `workloads/keccak-xN.md`).
//!
//! N Keccak-f[1600] permutations chained along a private 4-ary Merkle path:
//! node i's 128-byte message holds node i-1's digest at a private child
//! position, and the last digest is the public root.

/// Lane 16 of every input: Keccak-256 padding for a 128-byte message.
pub const PAD_LANE: u64 = 0x8000_0000_0000_0001;
/// Message lanes per input (128 bytes).
pub const MSG_LANES: usize = 16;
/// Digest lanes (256 bits).
pub const DIGEST_LANES: usize = 4;
/// Lanes in a Keccak-f[1600] state.
pub const STATE_LANES: usize = 25;

pub type State = [u64; STATE_LANES];

/// One `keccak-xN` instance.
#[derive(Clone, Debug)]
pub struct Instance {
    pub n: usize,
    /// Input state of each permutation.
    pub inputs: Vec<State>,
    /// Output state of each permutation.
    pub outputs: Vec<State>,
    /// Child position of the previous digest in node i's message, for i >= 1
    /// (index 0 is unused and set to 0).
    pub positions: Vec<u8>,
    /// Public root: lanes 0..4 of the last output.
    pub root: [u64; DIGEST_LANES],
}

/// SplitMix64, so the witness needs no RNG dependency and is identical everywhere.
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Keccak-f[1600], all 24 rounds.
pub fn permute(state: &State) -> State {
    let mut s = *state;
    keccak::f1600(&mut s);
    s
}

/// Input state for a 128-byte message given as 16 lanes.
pub fn padded_block(msg: &[u64; MSG_LANES]) -> State {
    let mut s = [0u64; STATE_LANES];
    s[..MSG_LANES].copy_from_slice(msg);
    s[MSG_LANES] = PAD_LANE;
    s
}

/// Digest (first four lanes) of an output state.
pub fn digest(out: &State) -> [u64; DIGEST_LANES] {
    [out[0], out[1], out[2], out[3]]
}

/// Deterministic witness from `(n, seed)`.
///
/// Draw order: the 16 leaf lanes; then, for each node i >= 1, its position
/// (low two bits of one draw) and its 12 sibling lanes in lane order.
pub fn generate(n: usize, seed: u64) -> Instance {
    assert!(n >= 1, "N must be at least 1");
    let mut rng = SplitMix64(seed);
    let mut inputs = Vec::with_capacity(n);
    let mut outputs = Vec::with_capacity(n);
    let mut positions = vec![0u8; n];

    let mut msg = [0u64; MSG_LANES];
    for lane in msg.iter_mut() {
        *lane = rng.next_u64();
    }
    for i in 0..n {
        if i > 0 {
            let prev = digest(&outputs[i - 1]);
            let p = (rng.next_u64() & 3) as usize;
            positions[i] = p as u8;
            for (lane, slot) in msg.iter_mut().enumerate() {
                *slot = if lane / DIGEST_LANES == p {
                    prev[lane % DIGEST_LANES]
                } else {
                    rng.next_u64()
                };
            }
        }
        let input = padded_block(&msg);
        outputs.push(permute(&input));
        inputs.push(input);
    }
    let root = digest(&outputs[n - 1]);
    Instance { n, inputs, outputs, positions, root }
}

/// Checks every relation of the workload: permutation, padding, chaining, root.
pub fn check(inst: &Instance) -> bool {
    if inst.inputs.len() != inst.n || inst.outputs.len() != inst.n || inst.positions.len() != inst.n {
        return false;
    }
    for i in 0..inst.n {
        let s = &inst.inputs[i];
        if permute(s) != inst.outputs[i] || s[MSG_LANES] != PAD_LANE {
            return false;
        }
        if s[MSG_LANES + 1..].iter().any(|&l| l != 0) {
            return false;
        }
        if i > 0 {
            let p = inst.positions[i] as usize;
            if p > 3 || s[4 * p..4 * p + 4] != digest(&inst.outputs[i - 1]) {
                return false;
            }
        }
    }
    inst.root == digest(&inst.outputs[inst.n - 1])
}

/// Message bytes of node i (128 bytes, little-endian lanes).
pub fn message_bytes(inst: &Instance, i: usize) -> [u8; 128] {
    let mut out = [0u8; 128];
    for lane in 0..MSG_LANES {
        out[8 * lane..8 * lane + 8].copy_from_slice(&inst.inputs[i][lane].to_le_bytes());
    }
    out
}

/// Root as 32 bytes, the way `keccak256` returns it.
pub fn root_bytes(inst: &Instance) -> [u8; 32] {
    let mut out = [0u8; 32];
    for lane in 0..DIGEST_LANES {
        out[8 * lane..8 * lane + 8].copy_from_slice(&inst.root[lane].to_le_bytes());
    }
    out
}

/// Default seed used by every measurement.
pub const DEFAULT_SEED: u64 = 0x6b65_6363_616b_784e; // "keccakxN"

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Keccak256};

    #[test]
    fn root_matches_independent_keccak256() {
        for n in [1, 2, 16, 20, 64] {
            let inst = generate(n, DEFAULT_SEED);
            assert!(check(&inst));
            let mut prev: Option<[u8; 32]> = None;
            for i in 0..n {
                let msg = message_bytes(&inst, i);
                if let Some(d) = prev {
                    let p = inst.positions[i] as usize;
                    assert_eq!(&msg[32 * p..32 * p + 32], &d);
                }
                let d: [u8; 32] = Keccak256::digest(msg).into();
                prev = Some(d);
            }
            assert_eq!(prev.unwrap(), root_bytes(&inst));
        }
    }

    #[test]
    fn tampering_is_caught() {
        let mut inst = generate(4, 1);
        inst.inputs[2][4 * inst.positions[2] as usize] ^= 1;
        assert!(!check(&inst));
    }

    #[test]
    fn positions_vary() {
        let inst = generate(64, DEFAULT_SEED);
        for p in 0..4u8 {
            assert!(inst.positions[1..].contains(&p));
        }
    }
}
