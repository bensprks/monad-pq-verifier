//! Prove a public demo note through the consumer API and output its public statement.

use monad_pq_prover::examples::rescue24_withdraw::{
    fixtures::withdrawal_fixture, prove_withdrawal_100,
};
use monad_pq_prover::hex_bytes;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let witness = withdrawal_fixture(1);
    let result = prove_withdrawal_100(&witness, &mut rand::rng())?;
    let statement = json!({
        "root": hex_bytes(&result.root()),
        "nullifier": hex_bytes(&result.nullifier()),
        "change_note": hex_bytes(&result.change_note()),
        "amount": witness.withdraw_amount,
        "recipient": hex_bytes(&witness.recipient),
        "proof": hex_bytes(&result.proof),
    });
    println!("{statement}");
    Ok(())
}
