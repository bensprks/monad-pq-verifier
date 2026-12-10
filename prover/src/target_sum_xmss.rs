//! Reference signer and verifier for `TargetSumXmss.sol`: generalized XMSS with the target-sum
//! Winternitz encoding (Constructions 3 and 6 of Drake, Khovratovich, Kudinov and Wagner,
//! "Hash-Based Multi-Signatures for Post-Quantum Ethereum", IACR CiC 2025 / ePrint 2025/055),
//! instantiated with Keccak-256 as in that paper's Section 7.2:
//!
//! - `Th(P, T, M) = keccak256(P || T || M)` for chains, leaves and tree nodes;
//! - `Th_msg(P, T, M, rho)` = the first `v * b` bits of `keccak256(P || T || rho || M)`;
//! - tweaks are 32-byte big-endian words whose top byte separates the domains:
//!   chain `ep << 32 | i << 16 | k`, tree `1 << 248 | l << 32 | j`, message `2 << 248 | ep`;
//! - signature `rho || y_0 .. y_{v-1} || path_0 .. path_{h-1}`, 32 bytes each.
//!
//! Every hash input starts with `P || T`, so the four hash domains have disjoint inputs. The
//! encoding is a codeword `x` of `v` chunks of `b` bits whose sum is exactly the target `T`;
//! the verifier walks chain `i` from position `x_i` to `2^b - 1`, i.e. exactly
//! `v * (2^b - 1) - T` chain hashes for every valid signature.
//!
//! The signer grinds a counter `k`: attempt `k` uses `rho_k = keccak256(prf || ep || k || M)`
//! and stops at the first codeword in the code, so `rho` is a fresh pseudorandom value per
//! attempt as Construction 3 samples it. Keys are stateless here: the caller must never sign
//! two messages under one leaf index.

use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;

pub type Hash = [u8; 32];

/// Maximum signing attempts `K` (Construction 3); the security bound grows with `log K`.
pub const MAX_ATTEMPTS: u32 = 1 << 16;

const DOMAIN_TREE: u8 = 1;
const DOMAIN_MSG: u8 = 2;

/// Scheme parameters: `b`-bit chunks (`w = 2^b`), `v` chains, target sum `T`, tree height `h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub chunk_bits: u32,
    pub chains: u32,
    pub target: u32,
    pub height: u32,
}

impl Params {
    /// `w = 16`, 64 chains, `2^10` leaves. `T = 512` sits above the mean chunk sum 480: the
    /// verifier walks 448 chain steps and the signer needs about 135 attempts on average.
    pub const W16_H10: Params = Params::new(4, 64, 512, 10);
    /// `w = 16`, 64 chains, `T = 512`, `2^14` leaves.
    pub const W16_H14: Params = Params::new(4, 64, 512, 14);
    /// `w = 16`, 40 chains (160-bit message digest), `T = 332`, `2^10` leaves: 268 verifier chain
    /// steps, about 133 signer attempts.
    pub const W16_V40_H10: Params = Params::new(4, 40, 332, 10);
    /// `w = 16`, 40 chains, `T = 332`, `2^14` leaves.
    pub const W16_V40_H14: Params = Params::new(4, 40, 332, 14);
    /// `w = 16`, 32 chains (128-bit message digest), `T = 272`, `2^10` leaves: 208 verifier chain
    /// steps, about 138 signer attempts.
    pub const W16_V32_H10: Params = Params::new(4, 32, 272, 10);
    /// `w = 16`, 32 chains, `T = 272`, `2^14` leaves.
    pub const W16_V32_H14: Params = Params::new(4, 32, 272, 14);
    /// `TargetSumXmss.sol` constant names, in `NAMED` order.
    pub const NAMES: [&'static str; 6] = [
        "W16_H10",
        "W16_H14",
        "W16_V40_H10",
        "W16_V40_H14",
        "W16_V32_H10",
        "W16_V32_H14",
    ];

    /// The named set called `name` (e.g. `"W16_V32_H14"`).
    pub fn by_name(name: &str) -> Option<Params> {
        Params::NAMES
            .iter()
            .position(|n| *n == name)
            .map(|i| Params::NAMED[i])
    }

    /// Every named set, in `TargetSumXmss.sol` order.
    pub const NAMED: [Params; 6] = [
        Params::W16_H10,
        Params::W16_H14,
        Params::W16_V40_H10,
        Params::W16_V40_H14,
        Params::W16_V32_H10,
        Params::W16_V32_H14,
    ];

    pub const fn new(chunk_bits: u32, chains: u32, target: u32, height: u32) -> Self {
        assert!(
            chunk_bits >= 1 && chunk_bits <= 8,
            "chunk_bits must be in 1..=8"
        );
        assert!(
            chains >= 1 && chains * chunk_bits <= 256,
            "v * b must be at most 256"
        );
        assert!(
            target <= chains * ((1 << chunk_bits) - 1),
            "target above v * (w - 1)"
        );
        assert!(height >= 1 && height <= 32, "height must be in 1..=32");
        Params {
            chunk_bits,
            chains,
            target,
            height,
        }
    }

    /// The `w = 4, 8, 16, 32` sweep at `n = 32`: `v = floor(256 / b)` chains and `T` the
    /// rounded-up mean chunk sum, so the verifier walks `floor(v * (w - 1) / 2)` chain steps.
    pub fn sweep(height: u32) -> [Params; 4] {
        [2, 3, 4, 5].map(|b| {
            let v = 256 / b;
            Params::new(b, v, (v * ((1 << b) - 1)).div_ceil(2), height)
        })
    }

    pub const fn w(&self) -> u32 {
        1 << self.chunk_bits
    }

    pub const fn signature_len(&self) -> usize {
        32 * (1 + self.chains + self.height) as usize
    }

    /// Chain hashes the verifier evaluates for every valid signature.
    pub const fn verifier_chain_steps(&self) -> u32 {
        self.chains * (self.w() - 1) - self.target
    }

    /// `Pr[sum of v uniform b-bit chunks = T]`, i.e. `1 - delta` of Lemma 7 for a uniform `Th_msg`.
    pub fn target_probability(&self) -> f64 {
        let w = self.w() as usize;
        let mut dist = vec![1.0f64];
        for _ in 0..self.chains {
            let mut next = vec![0.0f64; dist.len() + w - 1];
            for (s, &p) in dist.iter().enumerate() {
                for slot in &mut next[s..s + w] {
                    *slot += p / w as f64;
                }
            }
            dist = next;
        }
        dist[self.target as usize]
    }
}

fn keccak(parts: &[&[u8]]) -> Hash {
    Keccak256Hash {}.hash_iter_slices(parts.iter().copied())
}

fn word(top: u8, mid: u32, low: u32) -> Hash {
    let mut t = [0u8; 32];
    t[0] = top;
    t[24..28].copy_from_slice(&mid.to_be_bytes());
    t[28..32].copy_from_slice(&low.to_be_bytes());
    t
}

fn tweak_chain(ep: u32, chain: u32, pos: u32) -> Hash {
    word(0, ep, (chain << 16) | pos)
}

fn tweak_tree(level: u32, index: u32) -> Hash {
    word(DOMAIN_TREE, level, index)
}

fn tweak_msg(ep: u32) -> Hash {
    word(DOMAIN_MSG, 0, ep)
}

/// `Chain(P, start, steps, y)`: step `j` hashes into position `start + j` with tweak `(ep, i, start + j)`.
fn chain(seed: &Hash, ep: u32, i: u32, start: u32, steps: u32, mut y: Hash) -> Hash {
    for pos in start + 1..=start + steps {
        y = keccak(&[seed, &tweak_chain(ep, i, pos), &y]);
    }
    y
}

/// `IncEnc_TSW`: the first `v * b` bits of the message hash as `v` big-endian chunks, or `None`
/// if their sum is not the target.
pub fn encode(p: &Params, seed: &Hash, ep: u32, rho: &Hash, msg: &Hash) -> Option<Vec<u32>> {
    let digest = keccak(&[seed, &tweak_msg(ep), rho, msg]);
    let b = p.chunk_bits as usize;
    let x: Vec<u32> = (0..p.chains as usize)
        .map(|i| {
            (i * b..(i + 1) * b).fold(0u32, |acc, bit| {
                (acc << 1) | u32::from((digest[bit / 8] >> (7 - bit % 8)) & 1)
            })
        })
        .collect();
    (x.iter().sum::<u32>() == p.target).then_some(x)
}

fn leaf(seed: &Hash, ep: u32, pk: &[Hash]) -> Hash {
    let mut parts: Vec<&[u8]> = vec![seed, &[]];
    let t = tweak_tree(0, ep);
    parts[1] = &t;
    parts.extend(pk.iter().map(|h| h.as_slice()));
    keccak(&parts)
}

fn node(seed: &Hash, level: u32, index: u32, left: &Hash, right: &Hash) -> Hash {
    keccak(&[seed, &tweak_tree(level, index), left, right])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub seed: Hash,
    pub root: Hash,
}

impl PublicKey {
    /// The 32-byte `IHashSigVerifier` public key `keccak256(seed || root)`.
    pub fn commitment(&self) -> Hash {
        keccak(&[&self.seed, &self.root])
    }
}

/// The `IHashSigVerifier` signature `seed || root || leafIndex (32-byte big-endian) || sig`.
pub fn encode_signature(pk: &PublicKey, ep: u32, sig: &[u8]) -> Vec<u8> {
    let mut leaf = [0u8; 32];
    leaf[28..].copy_from_slice(&ep.to_be_bytes());
    [&pk.seed[..], &pk.root[..], &leaf[..], sig].concat()
}

/// Verifies an `IHashSigVerifier` signature against the public key `commitment`, returning the
/// signed leaf index (`TargetSumXmss.verifyEncoded`).
pub fn verify_encoded(p: &Params, commitment: &Hash, msg: &Hash, encoded: &[u8]) -> Option<u64> {
    if encoded.len() < 96 || encoded[64..88].iter().any(|&b| b != 0) {
        return None;
    }
    let pk = PublicKey {
        seed: encoded[..32].try_into().unwrap(),
        root: encoded[32..64].try_into().unwrap(),
    };
    let ep = u64::from_be_bytes(encoded[88..96].try_into().unwrap());
    (pk.commitment() == *commitment && verify(p, &pk, ep, msg, &encoded[96..])).then_some(ep)
}

pub struct SecretKey {
    pub params: Params,
    seed: Hash,
    sk_seed: Hash,
    prf_key: Hash,
    /// `levels[l][j]` is tree node `X_{l, j}`; `levels[0]` are the leaves.
    levels: Vec<Vec<Hash>>,
}

/// A signature with the grinding counter that produced its `rho`.
pub struct Signed {
    pub bytes: Vec<u8>,
    pub counter: u32,
}

fn derive(label: &[u8], master: &Hash) -> Hash {
    keccak(&[b"monad-pq target-sum xmss ", label, master])
}

impl SecretKey {
    /// Deterministic key generation from a 32-byte master secret.
    pub fn generate(params: Params, master: &Hash) -> (PublicKey, SecretKey) {
        let seed = derive(b"public parameter", master);
        let sk_seed = derive(b"chain secrets", master);
        let prf_key = derive(b"randomness", master);
        let w1 = params.w() - 1;
        let leaves: Vec<Hash> = (0..1u32 << params.height)
            .map(|ep| {
                let pk: Vec<Hash> = (0..params.chains)
                    .map(|i| {
                        let sk = keccak(&[&sk_seed, &ep.to_be_bytes(), &i.to_be_bytes()]);
                        chain(&seed, ep, i, 0, w1, sk)
                    })
                    .collect();
                leaf(&seed, ep, &pk)
            })
            .collect();
        let mut levels = vec![leaves];
        for l in 1..=params.height {
            let prev = &levels[l as usize - 1];
            let next = prev
                .chunks(2)
                .enumerate()
                .map(|(j, pair)| node(&seed, l, j as u32, &pair[0], &pair[1]))
                .collect();
            levels.push(next);
        }
        let root = levels[params.height as usize][0];
        let sk = SecretKey {
            params,
            seed,
            sk_seed,
            prf_key,
            levels,
        };
        (PublicKey { seed, root }, sk)
    }

    pub fn rho(&self, ep: u32, counter: u32, msg: &Hash) -> Hash {
        keccak(&[
            &self.prf_key,
            &ep.to_be_bytes(),
            &counter.to_be_bytes(),
            msg,
        ])
    }

    /// Signs `msg` under leaf `ep`, or returns `None` if no codeword is found in `MAX_ATTEMPTS`.
    pub fn sign(&self, ep: u32, msg: &Hash) -> Option<Signed> {
        let p = &self.params;
        assert!(ep < 1 << p.height, "leaf index out of range");
        let (counter, rho, x) = (0..MAX_ATTEMPTS).find_map(|k| {
            let rho = self.rho(ep, k, msg);
            encode(p, &self.seed, ep, &rho, msg).map(|x| (k, rho, x))
        })?;
        let mut bytes = Vec::with_capacity(p.signature_len());
        bytes.extend_from_slice(&rho);
        for (i, &xi) in x.iter().enumerate() {
            let sk = keccak(&[&self.sk_seed, &ep.to_be_bytes(), &(i as u32).to_be_bytes()]);
            bytes.extend_from_slice(&chain(&self.seed, ep, i as u32, 0, xi, sk));
        }
        for l in 0..p.height {
            bytes.extend_from_slice(&self.levels[l as usize][((ep >> l) ^ 1) as usize]);
        }
        Some(Signed { bytes, counter })
    }
}

/// `SIG.Ver(pk, ep, M, sigma)` with exact-length framing and `ep < 2^h`.
pub fn verify(p: &Params, pk: &PublicKey, ep: u64, msg: &Hash, sig: &[u8]) -> bool {
    if sig.len() != p.signature_len() || ep >= 1u64 << p.height {
        return false;
    }
    let ep = ep as u32;
    let word_at = |k: usize| -> Hash { sig[32 * k..32 * k + 32].try_into().unwrap() };
    let rho = word_at(0);
    let Some(x) = encode(p, &pk.seed, ep, &rho, msg) else {
        return false;
    };
    let pks: Vec<Hash> = x
        .iter()
        .enumerate()
        .map(|(i, &xi)| chain(&pk.seed, ep, i as u32, xi, p.w() - 1 - xi, word_at(1 + i)))
        .collect();
    let mut cur = leaf(&pk.seed, ep, &pks);
    for l in 0..p.height {
        let sib = word_at(1 + p.chains as usize + l as usize);
        let parent = ep >> (l + 1);
        cur = if (ep >> l) & 1 == 0 {
            node(&pk.seed, l + 1, parent, &cur, &sib)
        } else {
            node(&pk.seed, l + 1, parent, &sib, &cur)
        };
    }
    cur == pk.root
}

/// Test message `j`: `keccak256("message" || j)`.
pub fn test_message(j: u32) -> Hash {
    keccak(&[b"message", &j.to_be_bytes()])
}

/// Test master secret for `seed`: `keccak256("master" || seed)`.
pub fn test_master(seed: u64) -> Hash {
    keccak(&[b"master", &seed.to_be_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(h: &[u8]) -> String {
        crate::hex_bytes(h)
    }

    #[test]
    fn roundtrip_and_mutations_across_sweep() {
        let named_shapes = [Params::new(4, 40, 332, 3), Params::new(4, 32, 272, 3)];
        for p in Params::sweep(3).into_iter().chain(named_shapes) {
            let (pk, sk) = SecretKey::generate(p, &test_master(7));
            for ep in 0..8u32 {
                let msg = test_message(ep);
                let s = sk.sign(ep, &msg).expect("codeword");
                assert_eq!(s.bytes.len(), p.signature_len());
                assert!(verify(&p, &pk, ep.into(), &msg, &s.bytes), "{p:?} ep {ep}");
                assert!(!verify(&p, &pk, ((ep + 1) % 8).into(), &msg, &s.bytes));
                assert!(!verify(&p, &pk, ep as u64 + 8, &msg, &s.bytes));
                assert!(!verify(&p, &pk, ep.into(), &test_message(99), &s.bytes));
            }
            let msg = test_message(0);
            let s = sk.sign(0, &msg).unwrap();
            // Every bit of rho, then one byte of every chain value and path node.
            let flips = (0..256).map(|bit| (bit / 8, 1u8 << (bit % 8)));
            let words = (1..s.bytes.len() / 32).map(|k| (32 * k + k % 32, 1u8 << (k % 8)));
            for (i, mask) in flips.chain(words) {
                let mut m = s.bytes.clone();
                m[i] ^= mask;
                assert!(
                    !verify(&p, &pk, 0, &msg, &m),
                    "{p:?} flip byte {i} mask {mask}"
                );
            }
            let mut long = s.bytes.clone();
            long.push(0);
            assert!(!verify(&p, &pk, 0, &msg, &long));
            assert!(!verify(&p, &pk, 0, &msg, &s.bytes[..s.bytes.len() - 1]));
            let bad_root = PublicKey {
                root: [0; 32],
                ..pk
            };
            let bad_seed = PublicKey {
                seed: [0; 32],
                ..pk
            };
            assert!(!verify(&p, &bad_root, 0, &msg, &s.bytes));
            assert!(!verify(&p, &bad_seed, 0, &msg, &s.bytes));
            // Every other counter's rho either misses the target or yields a different codeword.
            for k in (0..s.counter).chain(s.counter + 1..s.counter + 64) {
                let mut m = s.bytes.clone();
                m[..32].copy_from_slice(&sk.rho(0, k, &msg));
                assert!(!verify(&p, &pk, 0, &msg, &m), "{p:?} counter {k}");
            }
        }
    }

    #[test]
    fn verifier_work_is_fixed() {
        assert_eq!(Params::W16_H10.verifier_chain_steps(), 448);
        assert_eq!(Params::W16_H10.signature_len(), 2400);
        assert_eq!(Params::W16_H14.signature_len(), 2528);
        let named: Vec<_> = Params::NAMED
            .iter()
            .map(|p| (p.signature_len(), p.verifier_chain_steps()))
            .collect();
        assert_eq!(
            named,
            [
                (2400, 448),
                (2528, 448),
                (1632, 268),
                (1760, 268),
                (1376, 208),
                (1504, 208)
            ]
        );
        let steps: Vec<_> = Params::sweep(10)
            .iter()
            .map(|p| (p.chains, p.target, p.verifier_chain_steps()))
            .collect();
        assert_eq!(
            steps,
            [
                (128, 192, 192),
                (85, 298, 297),
                (64, 480, 480),
                (51, 791, 790)
            ]
        );
        for p in Params::sweep(10) {
            let total: f64 = (0..=p.chains * (p.w() - 1))
                .map(|t| Params { target: t, ..p }.target_probability())
                .sum();
            assert!((total - 1.0).abs() < 1e-9);
        }
    }

    fn kat(p: Params, ep: u32) -> String {
        let (pk, sk) = SecretKey::generate(p, &test_master(1));
        let msg = test_message(ep);
        let s = sk.sign(ep, &msg).unwrap();
        assert!(verify(&p, &pk, ep.into(), &msg, &s.bytes));
        let got = format!(
            "{} {} {} {}",
            hex(&pk.seed),
            hex(&pk.root),
            s.counter,
            hex(&keccak(&[&s.bytes]))
        );
        println!("{p:?} ep {ep}: {got}");
        got
    }

    /// Known answers shared with `test/sig/TargetSumXmss.t.sol`: public parameter, root,
    /// grinding counter and `keccak256(signature)` for master `test_master(1)`.
    #[test]
    fn encoded_form() {
        let p = Params::new(4, 32, 272, 2);
        let (pk, sk) = SecretKey::generate(p, &test_master(3));
        let key = pk.commitment();
        for ep in 0..4u32 {
            let msg = test_message(ep);
            let enc = encode_signature(&pk, ep, &sk.sign(ep, &msg).unwrap().bytes);
            assert_eq!(enc.len(), 32 * (4 + 32 + 2));
            assert_eq!(verify_encoded(&p, &key, &msg, &enc), Some(ep.into()));
            assert_eq!(verify_encoded(&p, &pk.root, &msg, &enc), None);
            assert_eq!(verify_encoded(&p, &key, &test_message(ep + 1), &enc), None);
            for i in [0, 40, 70, 95, 96, enc.len() - 1] {
                let mut m = enc.clone();
                m[i] ^= 1;
                assert_eq!(verify_encoded(&p, &key, &msg, &m), None, "byte {i}");
            }
            assert_eq!(verify_encoded(&p, &key, &msg, &enc[..enc.len() - 1]), None);
        }
        assert_eq!(Params::by_name("W16_V32_H14"), Some(Params::W16_V32_H14));
        assert_eq!(Params::by_name("W16_V32"), None);
    }

    #[test]
    fn known_answers() {
        assert_eq!(kat(Params::new(4, 64, 480, 2), 3), KAT_W16_H2);
        assert_eq!(kat(Params::W16_H10, 1023), KAT_W16_H10);
        assert_eq!(kat(Params::new(4, 40, 332, 2), 3), KAT_W16_V40_H2);
        assert_eq!(kat(Params::new(4, 32, 272, 2), 3), KAT_W16_V32_H2);
    }

    const KAT_W16_V40_H2: &str = "0xc8c367ff2918244c50af7212c27ef4aecc0fcba7516f30f966c73a00b0504e04 \
        0xc7253818653801defe03e2407940e5e50c05bbae7dde0904fe0d4a417b00a919 109 \
        0xa1430db21a1bdf1143a7a0d51133e3012bca34440e24397c6efbfa7d47286c5b";
    const KAT_W16_V32_H2: &str = "0xc8c367ff2918244c50af7212c27ef4aecc0fcba7516f30f966c73a00b0504e04 \
        0x73fff2b6327ee5a4b5843ee41fd694715c67ff4cf25fadbdbde642876ed6c85d 41 \
        0x7ceb3ae6be250f706edab773e544afd242727a0747a93d43a1007cb917ee7537";

    const KAT_W16_H2: &str = "0xc8c367ff2918244c50af7212c27ef4aecc0fcba7516f30f966c73a00b0504e04 \
        0x028b3e4e7e17b36f4e1d36253e6f954463379eb400faca947363a8dca9041f9f 40 \
        0x000a73a96476ae52b6aedddacac040a30427820aaf41e29b52f05dfe6ce9768c";
    const KAT_W16_H10: &str = "0xc8c367ff2918244c50af7212c27ef4aecc0fcba7516f30f966c73a00b0504e04 \
        0x19c7e91b5622864fae2b69108293cc7b6e97bcf175599980ffd8e2e960ab11ac 253 \
        0x8fb74ac4f910ff9fbefb0617595a0a0bb48abbfb85e3ea446548f83e441aaa1a";
}
