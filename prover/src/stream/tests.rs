//! The streaming prover against the stock one, byte for byte.

use p3_keccak::Keccak256Hash;
use rand::SeedableRng;
use rand::rngs::StdRng;

use super::{StreamConfig, Streaming, build_stream_pcs, to_stock_proof};
use crate::stark_wire::{StarkConfig as StockConfig, encode_stark_proof_bytes};
use crate::synthetic::SyntheticAir;
use crate::{Challenger, FriConfig, build_pcs};

fn fri(log_blowup: usize, max_log_arity: usize, log_final_poly_len: usize) -> FriConfig {
    FriConfig {
        log_blowup,
        log_final_poly_len,
        max_log_arity,
        num_queries: 9,
        batch_pow_bits: 2,
        commit_pow_bits: 1,
        query_pow_bits: 3,
    }
}

fn challenger() -> Challenger {
    Challenger::from_hasher(vec![], Keccak256Hash {})
}

/// Proves `air` with both provers from the same seed; both must verify and encode identically.
fn same(air: SyntheticAir, log_height: usize, fri: &FriConfig, streaming: Streaming, seed: u64) {
    let trace = air.trace(log_height, seed);

    let (pcs, _) = build_pcs(&mut StdRng::seed_from_u64(seed), fri);
    let stock_config = StockConfig::new(pcs, challenger()).with_ood_proof_of_work_bits(2);
    let stock = crate::aux_stark::prove(&stock_config, &air, trace.clone(), &[]).expect("stock");

    let (pcs, _) = build_stream_pcs(&mut StdRng::seed_from_u64(seed), fri, streaming);
    let stream_config = StreamConfig::new(pcs, challenger()).with_ood_proof_of_work_bits(2);
    let stream =
        to_stock_proof(crate::aux_stark::prove(&stream_config, &air, trace, &[]).expect("stream"));

    crate::aux_stark::verify(&stock_config, &air, &stream, &[]).expect("streamed proof verifies");
    let rounds = stock.opening_proof.1.commit_phase_commits.len();
    let a = encode_stark_proof_bytes(&stock, fri.num_queries, rounds);
    let b = encode_stark_proof_bytes(&stream, fri.num_queries, rounds);
    assert!(
        a == b,
        "proofs differ ({} vs {} bytes): {air:?}, log_height {log_height}, blowup {}, arity {}, {streaming:?}",
        a.len(),
        b.len(),
        fri.log_blowup,
        fri.max_log_arity,
    );
}

fn streamings() -> [Streaming; 5] {
    [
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
fn aux_stark_matches_stock() {
    let shapes = [
        (
            SyntheticAir {
                width: 9,
                aux_width: 2,
                degree: 3,
            },
            7,
        ),
        (
            SyntheticAir {
                width: 4,
                aux_width: 0,
                degree: 2,
            },
            6,
        ),
        (
            SyntheticAir {
                width: 3,
                aux_width: 1,
                degree: 5,
            },
            6,
        ),
    ];
    for (i, (air, log_height)) in shapes.into_iter().enumerate() {
        for (k, s) in streamings().into_iter().enumerate() {
            let f = if k % 2 == 0 {
                fri(2, 3, 1)
            } else {
                fri(3, 1, 0)
            };
            same(air, log_height, &f, s, (10 * i + k) as u64);
        }
    }
}

#[test]
fn dkim_width_matches_stock() {
    same(
        SyntheticAir {
            width: 217,
            aux_width: 7,
            degree: 3,
        },
        8,
        &fri(4, 3, 3),
        Streaming::default(),
        7,
    );
}

#[test]
fn single_use_private_openings() {
    use crate::{EF, F};
    use p3_commit::{OpeningRequest, Pcs, UnivariateStarkPcs};
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::dense::RowMajorMatrix;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let make = |b| {
        build_stream_pcs(
            &mut StdRng::seed_from_u64(11),
            &fri(b, 2, 0),
            Streaming::default(),
        )
        .0
    };
    let pcs = make(2);
    let input = || {
        [(
            pcs.natural_domain_for_degree(256),
            RowMajorMatrix::new(vec![F::ONE; 128], 1),
        )]
    };
    let private = || pcs.commit(input()).unwrap().1;
    let request = |data| OpeningRequest {
        prover_data: data,
        points: vec![vec![EF::from_u8(7)]],
    };
    let data = private();
    assert!(!format!("{data:?}").contains("seed"));
    assert!(
        catch_unwind(AssertUnwindSafe(
            || make(3).open(vec![request(&data)], &mut challenger())
        ))
        .is_err()
    );
    let open = || pcs.open(vec![request(&data)], &mut challenger()).unwrap();
    std::thread::scope(|s| {
        let a = s.spawn(open);
        let b = s.spawn(open);
        assert_ne!(a.join().is_ok(), b.join().is_ok());
    });
    assert!(catch_unwind(AssertUnwindSafe(open)).is_err());
    let duplicate = private();
    assert!(
        catch_unwind(AssertUnwindSafe(|| pcs.open(
            vec![request(&duplicate), request(&duplicate)],
            &mut challenger()
        )))
        .is_err()
    );
    let public = pcs.commit_preprocessing(input()).unwrap().1;
    for _ in 0..2 {
        pcs.open_with_preprocessing(vec![request(&public)], &mut challenger(), Some(0))
            .unwrap();
    }
}
