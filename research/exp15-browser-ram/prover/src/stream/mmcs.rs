//! A salted Keccak-256 Merkle tree over an LDE it never holds in full.

use std::collections::BTreeMap;
use std::sync::Mutex;

use chacha20::ChaCha12Rng;
use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs};
use p3_field::PrimeCharacteristicRing;
use p3_keccak::KeccakF;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::{Dimensions, Matrix};
use p3_maybe_rayon::prelude::*;
use p3_merkle_tree::{MerkleTree, MerkleTreeError, PrunedMerklePaths};
use p3_symmetric::PseudoCompressionFunction;
use p3_util::log2_ceil_usize;
use rand::SeedableRng;

use super::{Streaming, coset_eval, leaf_point};
use crate::config::{
    Cap, Compress, Dft, Digest, F, FieldHash, PackedF, PackedW, SALT_ELEMS, StockMmcs, U64Hash,
};

/// A drop-in for [`StockMmcs`] whose commitments and openings are identical, for matrices it
/// is handed as coefficients ([`StreamMmcs::commit_polys`]).
#[derive(Debug)]
pub struct StreamMmcs {
    hash: FieldHash,
    compress: Compress,
    cap_height: usize,
    pub streaming: Streaming,
    dft: Dft,
    /// The salt keystream: the same generator, seed and draws as the stock tree's `StdRng`.
    rng: Mutex<ChaCha12Rng>,
}

/// What a streaming commitment keeps: the coefficients, where each block's salts start in the
/// keystream, and the digest levels from `keep` up.
#[derive(Debug)]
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

impl StreamData {
    /// Bytes this commitment retains: coefficients, digests and keystream positions.
    pub fn retained_bytes(&self) -> usize {
        let coeffs: usize = self.polys.iter().map(|p| p.values.len() * 4).sum();
        let digests: usize = self.levels.iter().map(|l| l.len() * 32).sum();
        let pos: usize = self.salt_pos.iter().map(|p| p.len() * 16).sum();
        coeffs + digests + pos
    }

    pub fn width(&self, m: usize) -> usize {
        self.polys[m].width()
    }

    /// The block size the opening reuses for this commitment's batched quotient.
    pub(crate) fn log_block_for_open(&self) -> usize {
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
    pub fn new(cap_height: usize, seed: [u8; 32], streaming: Streaming) -> Self {
        let h = U64Hash::new(KeccakF {});
        Self {
            hash: FieldHash::new(h),
            compress: Compress::new(h),
            cap_height,
            streaming,
            dft: Dft::default(),
            rng: Mutex::new(ChaCha12Rng::from_seed(seed)),
        }
    }

    /// The stock tree, for verification (salts play no part in it).
    fn stock(&self) -> StockMmcs {
        crate::config::stock_mmcs(self.cap_height, [0; 32])
    }

    fn salts(seed: [u8; 32], pos: u128, rows: usize) -> RowMajorMatrix<F> {
        let mut rng = ChaCha12Rng::from_seed(seed);
        rng.set_word_pos(pos);
        RowMajorMatrix::rand(&mut rng, rows, SALT_ELEMS)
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

    fn tree(&self, leaves: Vec<RowMajorMatrix<F>>) -> MerkleTree<F, u64, RowMajorMatrix<F>, 2, 4> {
        MerkleTree::new::<PackedF, PackedW, FieldHash, Compress>(&self.hash, &self.compress, leaves)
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
        let cap_h = self.cap_height.min(log_height);
        // Levels at and above the cap are never sent, so keep no level above it.
        let keep = self
            .streaming
            .keep_level
            .min(log_block)
            .min(log_height - cap_h);
        let b = 1usize << log_block;
        let blocks = 1usize << (log_height - log_block);

        // The stock tree draws each matrix's salts in row order, matrix after matrix. Walk the
        // keystream the same way, noting where each block starts.
        let (seed, salt_pos) = {
            let mut rng = self.rng.lock().unwrap();
            let seed = rng.get_seed();
            let pos: Vec<Vec<u128>> = polys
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
                .collect();
            (seed, pos)
        };

        let mut levels: Vec<Vec<Digest>> = (keep..=log_height)
            .map(|l| vec![[0u64; 4]; 1 << (log_height - l)])
            .collect();
        for t in 0..blocks {
            let start = t << log_block;
            let shift = leaf_point(log_height, start);
            let leaves = polys
                .iter()
                .zip(&salt_pos)
                .map(|(p, pos)| {
                    Self::salted(
                        coset_eval(&self.dft, p, shift, log_block, true),
                        &Self::salts(seed, pos[t], b),
                    )
                })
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
        let cap = Cap::new(levels[log_height - cap_h - keep].clone());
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
    fn open_pruned(
        &self,
        indices: &[usize],
        data: &StreamData,
    ) -> (
        Vec<Vec<Vec<F>>>,
        Vec<Vec<Vec<F>>>,
        PrunedMerklePaths<u64, 4>,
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
        // Plonky3's `walk_frontier` for a binary tree, stopping below the cap.
        let proof_levels = data.log_height - self.cap_height.min(data.log_height);
        let mut nodes: Vec<usize> = indices.to_vec();
        nodes.sort_unstable();
        nodes.dedup();
        let mut sibling_hashes = Vec::new();
        for level in 0..proof_levels {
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
            hash: self.hash.clone(),
            compress: self.compress.clone(),
            cap_height: self.cap_height,
            streaming: self.streaming,
            dft: self.dft.clone(),
            rng: Mutex::new(rng),
        }
    }
}

impl Mmcs<F> for StreamMmcs {
    type ProverData<M> = StreamData;
    type Commitment = Cap;
    type Proof = <StockMmcs as Mmcs<F>>::Proof;
    type MultiProof = <StockMmcs as Mmcs<F>>::MultiProof;
    type Error = MerkleTreeError;

    fn commit<M: Matrix<F>>(&self, _inputs: Vec<M>) -> (Self::Commitment, Self::ProverData<M>) {
        unimplemented!("a streaming tree is committed from coefficients: StreamMmcs::commit_polys")
    }

    fn open_batch<M: Matrix<F>>(&self, index: usize, data: &StreamData) -> BatchOpening<F, Self> {
        let (mut values, mut salts, _) = self.open_pruned(&[index], data);
        // A single path: every sibling, level by level.
        let proof_levels = data.log_height - self.cap_height.min(data.log_height);
        let group = self.group(data, index >> data.keep);
        let mut siblings = Vec::with_capacity(proof_levels);
        let mut idx = index;
        for level in 0..proof_levels {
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
        self.stock().verify_batch(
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
        self.stock()
            .verify_multi_batch(commit, dimensions, indices, opened_values, proof)
    }
}
