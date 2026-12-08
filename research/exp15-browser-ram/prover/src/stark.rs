//! uni-stark under hiding FRI (Experiment 12's baseline layout): Plonky3's `HidingFriPcs`, or
//! [`StreamHidingFriPcs`] in its place, with every random choice drawn from [`Seeds`].

use p3_fri::HidingFriPcs;
use p3_uni_stark::{
    StarkConfig, prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed,
};
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::config::{
    ChallengeMmcs, Challenger, Dft, EF, EXT, F, Fri, Seeds, StockMmcs, challenger, fri_params,
    stock_mmcs,
};
use crate::proxy::ProxyAir;
use crate::stream::{StreamFriPcs, StreamHidingFriPcs, StreamMmcs, Streaming};

pub type StockPcs = HidingFriPcs<F, Dft, StockMmcs, ChallengeMmcs, StdRng>;
pub type StockConfig = StarkConfig<StockPcs, EF, Challenger>;
pub type StreamConfig = StarkConfig<StreamHidingFriPcs, EF, Challenger>;
pub type StockProof = p3_uni_stark::Proof<StockConfig>;

/// Random codewords per committed matrix: the challenge field's degree, as in Experiment 12.
pub const RANDOM_CODEWORDS: usize = EXT;

pub fn stock_config(fri: &Fri, seeds: &Seeds) -> StockConfig {
    let pcs = StockPcs::new::<EF>(
        Dft::default(),
        stock_mmcs(fri.cap_height, seeds.input_mmcs),
        fri_params(fri, seeds.fri_mmcs),
        RANDOM_CODEWORDS,
        StdRng::from_seed(seeds.pcs),
    );
    StockConfig::new(pcs, challenger()).with_ood_proof_of_work_bits(fri.side_pow_bits)
}

pub fn stream_config(fri: &Fri, seeds: &Seeds, streaming: Streaming) -> StreamConfig {
    let inner = StreamFriPcs::new(
        StreamMmcs::new(fri.cap_height, seeds.input_mmcs, streaming),
        fri_params(fri, seeds.fri_mmcs),
    );
    let pcs = StreamHidingFriPcs::new(inner, RANDOM_CODEWORDS, seeds.pcs);
    StreamConfig::new(pcs, challenger()).with_ood_proof_of_work_bits(fri.side_pow_bits)
}

/// Prove with `$config` (setup first, untimed) and return `(postcard bytes, prove ms)`.
macro_rules! prove_bytes {
    ($config:expr, $air:expr, $trace:expr) => {{
        let config = $config;
        let air: &ProxyAir = $air;
        let setup = setup_preprocessed(&config, air, air.shape.log_height)
            .map_err(|e| format!("setup: {e:?}"))?;
        let pre = setup.map(|(d, _)| d);
        let start = crate::now_ms();
        let proof = prove_with_preprocessed(&config, air, $trace, &[], pre.as_ref())
            .map_err(|e| format!("prove: {e:?}"))?;
        let ms = crate::now_ms() - start;
        let bytes = postcard::to_allocvec(&proof).map_err(|e| e.to_string())?;
        Ok((bytes, ms))
    }};
}

/// Prove the proxy AIR's trace for `trace_seed` with the stock prover.
pub fn prove_stock(
    air: &ProxyAir,
    fri: &Fri,
    seeds: &Seeds,
    trace_seed: u64,
) -> Result<(Vec<u8>, f64), String> {
    prove_bytes!(stock_config(fri, seeds), air, air.trace::<F>(trace_seed))
}

/// Prove the proxy AIR's trace for `trace_seed` with the streaming prover.
pub fn prove_stream(
    air: &ProxyAir,
    fri: &Fri,
    seeds: &Seeds,
    streaming: Streaming,
    trace_seed: u64,
) -> Result<(Vec<u8>, f64), String> {
    prove_bytes!(
        stream_config(fri, seeds, streaming),
        air,
        air.trace::<F>(trace_seed)
    )
}

/// Verify a serialised proof with Plonky3's own verifier.
///
/// The verifying key's commitment depends on the salts, so it is recomputed from `seeds`.
pub fn verify(air: &ProxyAir, fri: &Fri, seeds: &Seeds, bytes: &[u8]) -> Result<(), String> {
    let config = stock_config(fri, seeds);
    let vk = setup_preprocessed(&config, air, air.shape.log_height)
        .map_err(|e| format!("setup: {e:?}"))?
        .map(|(_, k)| k);
    let (proof, rest): (StockProof, _) =
        postcard::take_from_bytes(bytes).map_err(|e| format!("decode: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing bytes".into());
    }
    verify_with_preprocessed(&config, air, &proof, &[], vk.as_ref())
        .map_err(|e| format!("verify: {e:?}"))
}
