//! A salted Keccak-256 Merkle tree over an LDE it never holds in full.

use std::collections::BTreeMap;
use std::sync::Mutex;

use chacha20::ChaCha12Rng;
use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs};
use p3_field::PrimeCharacteristicRing;
use p3_keccak::Keccak256Hash;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::{Dimensions, Matrix};
use p3_maybe_rayon::prelude::*;
use p3_merkle_tree::{MerkleTree, MerkleTreeError, PrunedMerklePaths};
use p3_symmetric::{MerkleCap, PseudoCompressionFunction};
use p3_util::log2_ceil_usize;
use rand::SeedableRng;
use rand::rngs::StdRng;

use super::{Streaming, coset_eval, leaf_point};
use crate::{Compress, Dft, F, FieldHash, SALT_ELEMS, ValMmcs};

type Digest = [u8; 32];
type Cap = MerkleCap<F, Digest>;

/// Rows of salts drawn at a time when only the keystream position matters.
const SKIP_ROWS: usize = 1 << 14;

/// The stock salted tree (cap height 0, as [`crate::build_pcs`] builds it) with salts from `seed`.
pub(crate) fn stock_mmcs(seed: [u8; 32]) -> ValMmcs {
    ValMmcs::new(
        FieldHash::new(Keccak256Hash {}),
        Compress::new(Keccak256Hash {}),
        0,
        StdRng::from_seed(seed),
    )
}

/// A drop-in for [`ValMmcs`] whose commitments and openings are identical, for matrices it is
/// handed as coefficients ([`StreamMmcs::commit_polys`]).
#[derive(Debug)]
pub struct StreamMmcs {
    hash: FieldHash,
    compress: Compress,
    pub streaming: Streaming,
    dft: Dft,
    /// The salt keystream: the same generator, seed and draws as the stock tree's `StdRng`.
    rng: Mutex<ChaCha12Rng>,
}

/// What a streaming commitment keeps: the coefficients, where each block's salts start in the
/// keystream, and the digest levels from `keep` up.
pub struct StreamData {
    /// Per matrix, `c'` with leaf `i` of the LDE equal to `c'(ω_N^{rev(i)})` (row-wise).
    pub polys: Vec<RowMajorMatrix<F>>,
    pub log_height: usize,
    log_block: usize,
    keep: usize,
    seed: [u8; 32],
    /// Keystream word position of the first salt of block `t` of matrix `m`: `salt_pos[m][t]`.
    salt_pos: Vec<Vec<u128>>,
    /// `levels[l - keep]`: the digests `l` levels above the leaves.
    levels: Vec<Vec<Digest>>,
}

impl std::fmt::Debug for StreamData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamData").finish_non_exhaustive()
    }
}

impl StreamData {
    /// Bytes this commitment retains: coefficients, digests and keystream positions.
    pub fn retained_bytes(&self) -> usize {
        let coeffs: usize = self.polys.iter().map(|p| p.values.len() * 4).sum();
        let digests: usize = self.levels.iter().map(|l| l.len() * 32).sum();
        let pos: usize = self.salt_pos.iter().map(|p| p.len() * 16).sum();
        coeffs + digests + pos
    }

    /// The block size the opening reuses for this commitment's batched quotient.
    pub(crate) fn log_block(&self) -> usize {
        self.log_block
    }
}

/// One recomputed group of `2^keep` leaves.
struct Group {
    rows: Vec<RowMajorMatrix<F>>,
    salts: Vec<RowMajorMatrix<F>>,
    /// `levels[l]` for `l < keep`: this group's digests `l` levels above the leaves.
    levels: Vec<Vec<Digest>>,
}

impl StreamMmcs {
    pub fn new(seed: [u8; 32], streaming: Streaming) -> Self {
        Self {
            hash: FieldHash::new(Keccak256Hash {}),
            compress: Compress::new(Keccak256Hash {}),
            streaming,
            dft: Dft::default(),
            rng: Mutex::new(ChaCha12Rng::from_seed(seed)),
        }
    }

    fn salts(seed: [u8; 32], pos: u128, rows: usize) -> RowMajorMatrix<F> {
        let mut rng = ChaCha12Rng::from_seed(seed);
        rng.set_word_pos(pos);
        RowMajorMatrix::rand(&mut rng, rows, SALT_ELEMS)
    }

    /// Advance the salt keystream past what the stock tree draws for one matrix of `rows` rows,
    /// without building that tree.
    pub(crate) fn skip_salts(&self, rows: usize) {
        let mut rng = self.rng.lock().unwrap();
        let mut left = rows;
        while left > 0 {
            let n = left.min(SKIP_ROWS);
            let _ = RowMajorMatrix::<F>::rand(&mut *rng, n, SALT_ELEMS);
            left -= n;
        }
    }

    /// `[row | salt row]` for every row: the leaf message the stock tree hashes for one matrix
    /// (it pairs the matrix with its salts side by side). One dense matrix lets the tree hash
    /// the rows in place; a `HorizontalPair` allocates a vector for every row it hashes.
    fn salted(rows: RowMajorMatrix<F>, salts: &RowMajorMatrix<F>) -> RowMajorMatrix<F> {
        let w = rows.width();
        let mut out = F::zero_vec((w + SALT_ELEMS) * rows.height());
        out.par_chunks_exact_mut(w + SALT_ELEMS)
            .zip(rows.values.par_chunks_exact(w))
            .zip(salts.values.par_chunks_exact(SALT_ELEMS))
            .for_each(|((o, r), s)| {
                o[..w].copy_from_slice(r);
                o[w..].copy_from_slice(s);
            });
        RowMajorMatrix::new(out, w + SALT_ELEMS)
    }

    fn tree(&self, leaves: Vec<RowMajorMatrix<F>>) -> MerkleTree<F, u8, RowMajorMatrix<F>, 2, 32> {
        MerkleTree::new::<F, u8, FieldHash, Compress>(&self.hash, &self.compress, leaves)
    }

    /// Commit to the LDEs of height `2^log_height` of `polys` (see [`StreamData::polys`]), with
    /// the commitment and salts the stock tree gives the materialised LDEs.
    pub fn commit_polys(
        &self,
        polys: Vec<RowMajorMatrix<F>>,
        log_height: usize,
    ) -> (Cap, StreamData) {
        assert!(!polys.is_empty(), "nothing to commit");
        let longest = polys
            .iter()
            .map(|p| log2_ceil_usize(p.height()))
            .max()
            .unwrap();
        let log_block = self.streaming.log_block.unwrap_or(longest).min(log_height);
        let keep = self.streaming.keep_level.min(log_block);
        let b = 1usize << log_block;
        let blocks = 1usize << (log_height - log_block);

        // The stock tree draws each matrix's salts in row order, matrix after matrix. With one
        // matrix that is block order, so each block's salts are drawn as the block is built. With
        // several, walk the keystream first to find where each block's salts start, and
        // regenerate them from there.
        let mut guard = self.rng.lock().unwrap();
        let rng: &mut ChaCha12Rng = &mut guard;
        let seed = rng.get_seed();
        let walked = polys.len() > 1;
        let mut salt_pos: Vec<Vec<u128>> = if walked {
            polys
                .iter()
                .map(|_| {
                    (0..blocks)
                        .map(|_| {
                            let p = rng.get_word_pos();
                            let _ = RowMajorMatrix::<F>::rand(&mut *rng, b, SALT_ELEMS);
                            p
                        })
                        .collect()
                })
                .collect()
        } else {
            vec![Vec::with_capacity(blocks)]
        };

        let mut levels: Vec<Vec<Digest>> = (keep..=log_height)
            .map(|l| vec![[0u8; 32]; 1 << (log_height - l)])
            .collect();
        for t in 0..blocks {
            let start = t << log_block;
            let shift = leaf_point(log_height, start);
            // Salts are drawn on one thread; draw them while the other threads run the DFTs.
            let (evals, salts) = join(
                || {
                    polys
                        .iter()
                        .map(|p| coset_eval(&self.dft, p, shift, log_block, true))
                        .collect::<Vec<_>>()
                },
                || {
                    if walked {
                        salt_pos
                            .iter()
                            .map(|pos| Self::salts(seed, pos[t], b))
                            .collect::<Vec<_>>()
                    } else {
                        salt_pos[0].push(rng.get_word_pos());
                        vec![RowMajorMatrix::rand(&mut *rng, b, SALT_ELEMS)]
                    }
                },
            );
            // A leaf hashes its row of every matrix of its height in order, so `[rows, salts]`
            // per matrix hashes as the stock `[row | salt]` without copying them side by side.
            let leaves = evals
                .into_iter()
                .zip(salts)
                .flat_map(|(e, s)| [e, s])
                .collect();
            let tree = self.tree(leaves);
            for l in keep..=log_block {
                let cap = tree.cap(log_block - l);
                levels[l - keep][start >> l..(start + b) >> l].copy_from_slice(cap.as_ref());
            }
        }
        for l in log_block + 1..=log_height {
            let (lower, upper) = levels.split_at_mut(l - keep);
            let below = &lower[l - 1 - keep];
            upper[0]
                .par_iter_mut()
                .enumerate()
                .for_each(|(i, d)| *d = self.compress.compress([below[2 * i], below[2 * i + 1]]));
        }
        let cap = Cap::new(levels[log_height - keep].clone());
        (
            cap,
            StreamData {
                polys,
                log_height,
                log_block,
                keep,
                seed,
                salt_pos,
                levels,
            },
        )
    }

    /// Recompute group `gid`: its rows, salts and lower digest levels.
    fn group(&self, data: &StreamData, gid: usize) -> Group {
        let g = 1usize << data.keep;
        let start = gid << data.keep;
        let t = start >> data.log_block;
        let offset = start - (t << data.log_block);
        let shift = leaf_point(data.log_height, start);
        let rows: Vec<_> = data
            .polys
            .iter()
            .map(|p| coset_eval(&self.dft, p, shift, data.keep, true))
            .collect();
        let salts: Vec<_> = data
            .salt_pos
            .iter()
            .map(|pos| {
                let all = Self::salts(data.seed, pos[t], offset + g);
                RowMajorMatrix::new(all.values[offset * SALT_ELEMS..].to_vec(), SALT_ELEMS)
            })
            .collect();
        let levels = if data.keep == 0 {
            vec![]
        } else {
            let leaves = rows
                .iter()
                .zip(&salts)
                .map(|(r, s)| Self::salted(r.clone(), s))
                .collect();
            let tree = self.tree(leaves);
            (0..data.keep)
                .map(|l| tree.cap(data.keep - l).as_ref().to_vec())
                .collect()
        };
        Group {
            rows,
            salts,
            levels,
        }
    }

    /// Rows, salts and the pruned multi-path of `indices`, as the stock hiding tree returns them.
    #[allow(clippy::type_complexity)]
    fn open_pruned(
        &self,
        indices: &[usize],
        data: &StreamData,
    ) -> (
        Vec<Vec<Vec<F>>>,
        Vec<Vec<Vec<F>>>,
        PrunedMerklePaths<u8, 32>,
    ) {
        let n = 1usize << data.log_height;
        let mut gids: Vec<usize> = indices
            .iter()
            .map(|&i| {
                assert!(i < n, "index {i} out of bounds for height {n}");
                i >> data.keep
            })
            .collect();
        gids.sort_unstable();
        gids.dedup();
        let groups: BTreeMap<usize, Group> = gids
            .par_iter()
            .map(|&gid| (gid, self.group(data, gid)))
            .collect::<Vec<_>>()
            .into_iter()
            .collect();
        let mask = (1usize << data.keep) - 1;
        let (values, salts): (Vec<Vec<Vec<F>>>, Vec<Vec<Vec<F>>>) = indices
            .iter()
            .map(|&i| {
                let grp = &groups[&(i >> data.keep)];
                let r = i & mask;
                (
                    grp.rows
                        .iter()
                        .map(|m| m.row_slice(r).unwrap().to_vec())
                        .collect(),
                    grp.salts
                        .iter()
                        .map(|m| m.row_slice(r).unwrap().to_vec())
                        .collect(),
                )
            })
            .unzip();

        let digest = |level: usize, idx: usize| -> Digest {
            if level >= data.keep {
                data.levels[level - data.keep][idx]
            } else {
                let up = data.keep - level;
                groups[&(idx >> up)].levels[level][idx & ((1 << up) - 1)]
            }
        };
        // Plonky3's `walk_frontier` for a binary tree, up to the root (cap height 0).
        let mut nodes: Vec<usize> = indices.to_vec();
        nodes.sort_unstable();
        nodes.dedup();
        let mut sibling_hashes = Vec::new();
        for level in 0..data.log_height {
            let mut parents = Vec::with_capacity(nodes.len());
            let mut i = 0;
            while i < nodes.len() {
                let group = nodes[i] / 2;
                let mut member = i;
                for k in 0..2 {
                    if member < nodes.len() && nodes[member] == 2 * group + k {
                        member += 1;
                    } else {
                        sibling_hashes.push(digest(level, 2 * group + k));
                    }
                }
                parents.push(group);
                i = member;
            }
            nodes = parents;
        }
        (values, salts, PrunedMerklePaths { sibling_hashes })
    }
}

/// Cloning forks the salt keystream as the stock tree does (a fresh seed drawn from it).
impl Clone for StreamMmcs {
    fn clone(&self) -> Self {
        let rng = ChaCha12Rng::from_rng(&mut *self.rng.lock().unwrap());
        Self {
            hash: self.hash,
            compress: self.compress.clone(),
            streaming: self.streaming,
            dft: self.dft.clone(),
            rng: Mutex::new(rng),
        }
    }
}

impl Mmcs<F> for StreamMmcs {
    type ProverData<M> = StreamData;
    type Commitment = Cap;
    type Proof = <ValMmcs as Mmcs<F>>::Proof;
    type MultiProof = <ValMmcs as Mmcs<F>>::MultiProof;
    type Error = MerkleTreeError;

    fn commit<M: Matrix<F>>(&self, _inputs: Vec<M>) -> (Self::Commitment, Self::ProverData<M>) {
        unimplemented!("a streaming tree is committed from coefficients: StreamMmcs::commit_polys")
    }

    fn open_batch<M: Matrix<F>>(&self, index: usize, data: &StreamData) -> BatchOpening<F, Self> {
        let (mut values, mut salts, _) = self.open_pruned(&[index], data);
        // A single path: every sibling, level by level.
        let group = self.group(data, index >> data.keep);
        let mut siblings = Vec::with_capacity(data.log_height);
        let mut idx = index;
        for level in 0..data.log_height {
            let sib = idx ^ 1;
            siblings.push(if level >= data.keep {
                data.levels[level - data.keep][sib]
            } else {
                group.levels[level][sib & ((1 << (data.keep - level)) - 1)]
            });
            idx >>= 1;
        }
        BatchOpening::new(values.pop().unwrap(), (salts.pop().unwrap(), siblings))
    }

    fn get_matrices<'a, M: Matrix<F>>(&self, _data: &'a StreamData) -> Vec<&'a M> {
        unimplemented!("a streaming tree holds no matrices")
    }

    fn get_matrix_heights<M: Matrix<F>>(&self, data: &StreamData) -> Vec<usize> {
        vec![1 << data.log_height; data.polys.len()]
    }

    fn get_max_height<M: Matrix<F>>(&self, data: &StreamData) -> usize {
        1 << data.log_height
    }

    fn verify_batch(
        &self,
        commit: &Cap,
        dimensions: &[Dimensions],
        index: usize,
        opening: BatchOpeningRef<'_, F, Self>,
    ) -> Result<(), MerkleTreeError> {
        let (values, proof) = opening.unpack();
        stock_mmcs([0; 32]).verify_batch(
            commit,
            dimensions,
            index,
            BatchOpeningRef::new(values, proof),
        )
    }

    fn open_multi_batch<M: Matrix<F>>(
        &self,
        indices: &[usize],
        data: &StreamData,
    ) -> (Vec<Vec<Vec<F>>>, Self::MultiProof) {
        let (values, salts, pruned) = self.open_pruned(indices, data);
        (values, (salts, pruned))
    }

    fn verify_multi_batch<R: AsRef<[F]> + PartialEq>(
        &self,
        commit: &Cap,
        dimensions: &[Dimensions],
        indices: &[usize],
        opened_values: &[Vec<R>],
        proof: &Self::MultiProof,
    ) -> Result<(), MerkleTreeError> {
        stock_mmcs([0; 32]).verify_multi_batch(commit, dimensions, indices, opened_values, proof)
    }
}
