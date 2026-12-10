# DKIM test emails

Three synthetic emails, signed with a **test-only** RSA-2048 key (`rsa` crate, `RsaPrivateKey::new` from `ChaCha20Rng::seed_from_u64(2026)`), the key `monad-zk-email`'s `crates/mze-dkim` end-to-end tests use. Each was verified and turned into a witness by `mze-dkim::witness::build`, and the file records that witness's inputs and the 263 public inputs `mze-dkim` computed (layout v1). The prover's `fixtures_match_mze_dkim_public_inputs` test checks that the AIR's own derivation reproduces them.

| File | `H` | From | `c=` | Notes |
|---|---:|---|---|---|
| `angle_relaxed.bin` | 535 B | `Alice Example <Alice@Example.com>` | `relaxed/relaxed` | mixed-case address, lowercased by the parser |
| `bare_relaxed_simple.bin` | 518 B | `alice@example.com` | `relaxed/simple` | bare address |
| `long_header.bin` | 1,375 B | angle form | `relaxed/relaxed` | 22 header SHA-256 blocks (a long `To:`), so H spans many trace blocks |

All use `d=example.com`, `s=s2026`, signed headers `from:subject:date:to:message-id`, and a Subject command `monad-zk-email: set key 0x… for account 0x… on chain 143 nonce N expires 1900000000 via 0x…` with nonce 1, 2, 3. Salts are `salt_from_bytes([7 + i; 32])`.

Format, little-endian integers:

```text
u32 len(H) || H || signature (256 B, big-endian) || modulus (256 B, big-endian)
          || salt (8 x u32, canonical) || public inputs (263 x u32, canonical)
```

`H` is the SHA-256 preimage of the signature: the relaxed-canonical signed header fields, then the `DKIM-Signature` field with an empty `b=` and no final CRLF.
