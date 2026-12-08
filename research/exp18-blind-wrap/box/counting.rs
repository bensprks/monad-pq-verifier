//! Keccak-256 with permutation counters, to count what a verifier hashes.
//!
//! `Counting<TAG>` behaves exactly like `p3_keccak::Keccak256Hash` (same digests) and adds the
//! number of Keccak-f[1600] permutations of each call to counter `TAG`: a padded Keccak-256 sponge
//! over `n` bytes runs `n / 136 + 1` permutations. Tags: 0 = Merkle leaf (row) hashing,
//! 1 = Merkle compression, 2 = Fiat-Shamir challenger (absorb/squeeze, PoW checks included).

use core::sync::atomic::{AtomicU64, Ordering};

use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;

pub static PERMS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
pub static CALLS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

pub const LEAF: usize = 0;
pub const COMPRESS: usize = 1;
pub const CHALLENGER: usize = 2;

#[derive(Clone, Copy, Debug, Default)]
pub struct Counting<const TAG: usize>;

fn add(tag: usize, nbytes: usize) {
    PERMS[tag].fetch_add((nbytes / 136 + 1) as u64, Ordering::Relaxed);
    CALLS[tag].fetch_add(1, Ordering::Relaxed);
}

pub fn reset() {
    for c in PERMS.iter().chain(CALLS.iter()) {
        c.store(0, Ordering::Relaxed);
    }
}

pub fn snapshot() -> ([u64; 3], [u64; 3]) {
    let p = [0, 1, 2].map(|i| PERMS[i].load(Ordering::Relaxed));
    let c = [0, 1, 2].map(|i| CALLS[i].load(Ordering::Relaxed));
    (p, c)
}

impl<const TAG: usize> CryptographicHasher<u8, [u8; 32]> for Counting<TAG> {
    fn hash_iter<I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = u8>,
    {
        let bytes: Vec<u8> = input.into_iter().collect();
        add(TAG, bytes.len());
        Keccak256Hash {}.hash_slice(&bytes)
    }

    fn hash_iter_slices<'a, I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let bytes: Vec<u8> = input.into_iter().flatten().copied().collect();
        add(TAG, bytes.len());
        Keccak256Hash {}.hash_slice(&bytes)
    }

    fn hash_many(&self, input: &[u8], out: &mut [[u8; 32]]) {
        if out.is_empty() {
            return;
        }
        let len = input.len() / out.len();
        for (o, msg) in out.iter_mut().zip(input.chunks_exact(len)) {
            add(TAG, len);
            *o = Keccak256Hash {}.hash_slice(msg);
        }
    }
}
