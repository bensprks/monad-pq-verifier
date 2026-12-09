//! Prints Plonky3's Poseidon2-KoalaBear-16 constants, linear layers (as matrices) and test
//! vectors as JSON, for the on-chain Poseidon2 deposit-cost harness of Experiment 20.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL, KoalaBear,
    default_koalabear_poseidon2_16,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::Permutation;

type F = KoalaBear;
type L = GenericPoseidon2LinearLayersKoalaBear;

fn u(v: &[F]) -> Vec<u32> {
    v.iter().map(|x| x.as_canonical_u32()).collect()
}

fn matrix(apply: fn(&mut [F; 16])) -> Vec<Vec<u32>> {
    // Row i, column j: coefficient of input j in output i.
    let mut cols = vec![];
    for j in 0..16 {
        let mut e = [F::ZERO; 16];
        e[j] = F::ONE;
        apply(&mut e);
        cols.push(u(&e));
    }
    (0..16).map(|i| (0..16).map(|j| cols[j][i]).collect()).collect()
}

fn main() {
    let perm = default_koalabear_poseidon2_16();
    let mut vectors = vec![];
    let inputs: Vec<[F; 16]> = vec![
        core::array::from_fn(|i| F::from_usize(i)),
        core::array::from_fn(|i| F::from_u32(0x7f00_0000 - 1 - 7919 * i as u32)),
        [F::ZERO; 16],
    ];
    for x in inputs {
        vectors.push(serde_json::json!({"input": u(&x), "output": u(&perm.permute(x))}));
    }
    let ext: fn(&mut [F; 16]) = |s| L::external_linear_layer(s);
    let int: fn(&mut [F; 16]) = |s| L::internal_linear_layer(s);
    let out = serde_json::json!({
        "field": "KoalaBear p = 2^31 - 2^24 + 1",
        "width": 16, "half_full_rounds": 4, "partial_rounds": 20, "sbox": 3,
        "rc_external_initial": KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.iter().map(|r| u(r)).collect::<Vec<_>>(),
        "rc_internal": u(&KOALABEAR_POSEIDON2_RC_16_INTERNAL),
        "rc_external_final": KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.iter().map(|r| u(r)).collect::<Vec<_>>(),
        "external_matrix": matrix(ext),
        "internal_matrix": matrix(int),
        "vectors": vectors,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
