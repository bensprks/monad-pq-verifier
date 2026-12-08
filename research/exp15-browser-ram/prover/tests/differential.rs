//! The streaming prover against Plonky3's own, byte for byte.

use exp15::config::{Fri, Seeds, stock_mmcs};
use exp15::proxy::{ProxyAir, Shape};
use exp15::run::{Job, Layout, Prover, run};
use exp15::stream::{StreamMmcs, Streaming};
use p3_commit::Mmcs;
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::bitrev::BitReversibleMatrix;
use p3_matrix::dense::RowMajorMatrix;

type F = exp15::config::F;

fn fri(
    log_blowup: usize,
    max_log_arity: usize,
    log_final_poly_len: usize,
    cap_height: usize,
) -> Fri {
    Fri {
        log_blowup,
        num_queries: 12,
        pow_bits: 2,
        side_pow_bits: 2,
        commit_pow_bits: 1,
        max_log_arity,
        log_final_poly_len,
        cap_height,
    }
}

fn job(layout: Layout, shape: Shape, fri: Fri, aux: usize, streaming: Streaming, seed: u64) -> Job {
    Job {
        name: String::new(),
        layout,
        prover: Prover::Stock,
        shape,
        fri,
        aux,
        streaming,
        seed,
        verify: true,
    }
}

fn same(mut j: Job) {
    j.prover = Prover::Stock;
    let (a, pa) = run(&j).expect("stock");
    j.prover = Prover::Stream;
    let (b, pb) = run(&j).expect("stream");
    assert_eq!(a.verified, Some(true), "stock: {:?}", a.verify_error);
    assert_eq!(b.verified, Some(true), "stream: {:?}", b.verify_error);
    assert!(
        pa == pb,
        "proofs differ: {} vs {} bytes, job {:?}",
        pa.len(),
        pb.len(),
        j
    );
}

fn streamings() -> Vec<Streaming> {
    vec![
        Streaming::default(),
        Streaming {
            log_block: Some(3),
            keep_level: 0,
        },
        Streaming {
            log_block: Some(4),
            keep_level: 2,
        },
        Streaming {
            log_block: Some(5),
            keep_level: 5,
        },
        Streaming {
            log_block: None,
            keep_level: 0,
        },
        Streaming {
            log_block: Some(20),
            keep_level: 9,
        },
    ]
}

#[test]
fn hiding_uni_stark_matches_stock() {
    let shapes = [
        Shape {
            log_height: 7,
            width: 9,
            preprocessed_width: 0,
            degree: 3,
            constraints: 9,
        },
        Shape {
            log_height: 6,
            width: 4,
            preprocessed_width: 2,
            degree: 2,
            constraints: 5,
        },
    ];
    for (i, shape) in shapes.into_iter().enumerate() {
        for (k, s) in streamings().into_iter().enumerate() {
            let f = if k % 2 == 0 {
                fri(2, 3, 1, 0)
            } else {
                fri(3, 1, 0, 2)
            };
            same(job(
                Layout::Hiding,
                shape.clone(),
                f,
                0,
                s,
                (10 * i + k) as u64,
            ));
        }
    }
}

#[test]
fn lean_matches_stock() {
    let shapes = [
        (
            Shape {
                log_height: 8,
                width: 7,
                preprocessed_width: 0,
                degree: 3,
                constraints: 7,
            },
            2,
        ),
        (
            Shape {
                log_height: 8,
                width: 5,
                preprocessed_width: 0,
                degree: 2,
                constraints: 5,
            },
            0,
        ),
    ];
    for (i, (shape, aux)) in shapes.into_iter().enumerate() {
        for (k, s) in streamings().into_iter().enumerate() {
            let f = if k % 2 == 0 {
                fri(3, 3, 2, 0)
            } else {
                fri(2, 2, 0, 1)
            };
            same(job(
                Layout::Lean,
                shape.clone(),
                f,
                aux,
                s,
                (100 + 10 * i + k) as u64,
            ));
        }
    }
}

#[test]
fn a_changed_streamed_proof_is_rejected() {
    let shape = Shape {
        log_height: 6,
        width: 4,
        preprocessed_width: 0,
        degree: 2,
        constraints: 4,
    };
    let f = fri(2, 2, 1, 0);
    let mut j = job(
        Layout::Hiding,
        shape.clone(),
        f.clone(),
        0,
        Streaming {
            log_block: Some(3),
            keep_level: 1,
        },
        7,
    );
    j.prover = Prover::Stream;
    let (_, bytes) = run(&j).unwrap();
    let air = ProxyAir::new(shape);
    let seeds = Seeds::fixed(7);
    assert!(exp15::stark::verify(&air, &f, &seeds, &bytes).is_ok());
    let mut rejected = 0;
    let step = (bytes.len() / 97).max(1);
    for at in (0..bytes.len()).step_by(step) {
        let mut b = bytes.clone();
        b[at] ^= 1;
        if exp15::stark::verify(&air, &f, &seeds, &b).is_err() {
            rejected += 1;
        }
    }
    assert!(rejected > 0);
    let total = bytes.len().div_ceil(step);
    // A flipped bit in a varint length can leave a decodable proof; every other flip must fail.
    assert!(
        rejected * 10 >= total * 9,
        "{rejected} of {total} single-bit changes rejected"
    );
}

/// The tree alone: commitment and openings equal the stock tree's on the materialised LDE.
#[test]
fn stream_mmcs_matches_stock_tree() {
    let dft = Radix2DitParallel::<F>::default();
    for (log_n, log_blowup, widths, cap, s) in [
        (
            4usize,
            2usize,
            vec![3usize, 1],
            0usize,
            Streaming {
                log_block: Some(2),
                keep_level: 0,
            },
        ),
        (
            5,
            1,
            vec![2],
            3,
            Streaming {
                log_block: Some(4),
                keep_level: 3,
            },
        ),
        (
            3,
            3,
            vec![5, 6, 1],
            1,
            Streaming {
                log_block: None,
                keep_level: 2,
            },
        ),
        (
            6,
            2,
            vec![4],
            2,
            Streaming {
                log_block: Some(3),
                keep_level: 6,
            },
        ),
    ] {
        let seed = [log_n as u8; 32];
        let n = 1 << log_n;
        let log_h = log_n + log_blowup;
        let coeffs: Vec<RowMajorMatrix<F>> = widths
            .iter()
            .enumerate()
            .map(|(m, &w)| {
                RowMajorMatrix::new(
                    (0..n * w)
                        .map(|i| F::from_u64((i * 7919 + m * 31 + 1) as u64))
                        .collect(),
                    w,
                )
            })
            .collect();
        // The stock LDE of c' over gK is the plain DFT of c' (see stream::coset_coefficients).
        let ldes: Vec<RowMajorMatrix<F>> = coeffs
            .iter()
            .map(|c| {
                let mut v = c.values.clone();
                v.resize(c.width() << log_h, F::ZERO);
                dft.dft_batch(RowMajorMatrix::new(v, c.width()))
                    .bit_reverse_rows()
                    .to_row_major_matrix()
            })
            .collect();
        let stock = stock_mmcs(cap, seed);
        let stream = StreamMmcs::new(cap, seed, s);
        let (c1, d1) = stock.commit(ldes);
        let (c2, d2) = stream.commit_polys(coeffs, log_h);
        assert_eq!(c1, c2);
        let idx: Vec<usize> = (0..(1 << log_h))
            .step_by(3)
            .chain([1, 1, 0, (1 << log_h) - 1])
            .collect();
        let (v1, p1) = stock.open_multi_batch::<RowMajorMatrix<F>>(&idx, &d1);
        let (v2, p2) = stream.open_multi_batch::<RowMajorMatrix<F>>(&idx, &d2);
        assert_eq!(v1, v2);
        assert_eq!(
            postcard::to_allocvec(&p1).unwrap(),
            postcard::to_allocvec(&p2).unwrap()
        );
        for &i in &idx[..4] {
            let (a, pa) = stock.open_batch::<RowMajorMatrix<F>>(i, &d1).unpack();
            let (b, pb) = stream.open_batch::<RowMajorMatrix<F>>(i, &d2).unpack();
            assert_eq!(a, b);
            assert_eq!(pa, pb);
        }
        // Cloning forks the salt stream the same way.
        let (c3, _) = stock
            .clone()
            .commit(vec![RowMajorMatrix::new(vec![F::ONE; 1 << log_h], 1)]);
        let (c4, _) = stream
            .clone()
            .commit_polys(vec![RowMajorMatrix::new(vec![F::ONE], 1)], log_h);
        assert_eq!(c3, c4);
    }
}
