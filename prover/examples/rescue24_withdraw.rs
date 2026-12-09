//! Prove a public demo note through the consumer API and output its public statement.

use monad_pq_prover::hex_bytes;
use monad_pq_prover::rescue24::{fixtures::withdrawal_fixture, prove_withdrawal};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let witness = withdrawal_fixture(1);
    let result = prove_withdrawal(&witness, &mut rand::rng())?;
    let packed = |offset: usize| {
        let word = result.public_inputs[offset..offset + 8]
            .iter()
            .flat_map(|element| element.to_be_bytes())
            .collect::<Vec<_>>();
        hex_bytes(&word)
    };
    let statement = json!({
        "root": packed(0),
        "nullifier": packed(8),
        "change_note": packed(16),
        "amount": witness.withdraw_amount,
        "recipient": hex_bytes(&witness.recipient),
        "proof": hex_bytes(&result.proof),
    });
    println!("{statement}");
    Ok(())
}
