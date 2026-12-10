# Reference example: DKIM email statement

A statement that an email carries a valid DKIM signature under a published RSA-2048 key, and that binds the signing domain, a command in the Subject, a salted commitment to the From address, and a nullifier. Its public inputs are layout v1 of `monad-zk-email` (263 elements). Applications define their own statements; this one shows a large AIR (SHA-256, RSA, a byte-level parser and Rescue-24 in one trace) on the core stack.

| | |
|---|---|
| Statement | Strict DKIM header parse, SHA-256 of the headers and of the Subject value, RSA-2048 PKCS#1 v1.5 (`e = 65537`), Rescue-24 email commitment and nullifier |
| Circuit | `DkimAir`, 217 columns + 7 extension aux columns × 2^14 rows, 626 constraints of degree ≤ 4, 8 quotient chunks (`prover/src/examples/dkim_email`) |
| Verifier | `DkimEmail100Verifier`, 121,582 B runtime, 102-bit proven soundness; constraints run as a 6,649-op `ConstraintProgram` |
| Measured on local Monad | 114.3 KB proofs, 11.18M charged gas |

## Verify

Deploy `DkimEmail100Verifier`. The [profile](profile.json) records its `configHash()`, AIR digest, proof parameters and compiler settings. `publicInputLayout()` returns `keccak256("monad-zk-email.dkim-public-inputs.v1")`.

| Public inputs | Encoding |
|---|---|
| `[0, 187)` | RSA modulus, 11-bit limbs, least significant first |
| `187`, `[188, 209)` | domain (`d=`) length 1..63, then 3 bytes per element, big-endian, zero padded |
| `209`, `[210, 231)` | selector (`s=`), as the domain |
| `[231, 239)` | email commitment, Rescue-24 lanes, lane 0 first |
| `[239, 255)` | SHA-256 of the Subject value, 16-bit limbs, most significant first |
| `[255, 263)` | nullifier, Rescue-24 lanes, lane 0 first |

`DkimChallengeValues` evaluates `N(γ)` and the domain and selector byte RLCs from the public inputs, and reverts with `NonCanonicalPublicInput()` unless every modulus limb is below `2^11` (the bound the RSA chip's no-wraparound argument needs), the top limb is 2 or 3 and the modulus is odd, every command-hash limb is below `2^16`, and each name has length 1..63, elements below `2^24` and zero bytes past its length. The verifier itself rejects any element `≥ p`.

## Prove

`DkimInput { header, signature, modulus, salt }` holds the witness: `header` is the SHA-256 preimage of the signature (relaxed-canonical signed fields, then the `DKIM-Signature` field with an empty `b=` and no final CRLF). `derive` runs the parser and the native checks and returns the public inputs; `main_trace` builds the trace for `monad_pq_prover::aux_stark::prove`. To regenerate the verifier and two proofs of the [test emails](fixtures/README.md):

```bash
cd prover
cargo run --release --bin monad-pq-stark -- --air dkim --log-height 14 --log-blowup 7 --queries 22 \
  --max-log-arity 3 --log-final-poly 3 --query-pow 26 --ood-pow 24 --batch-pow 24 --commit-pow 20 \
  --proofs 2 --seed 42 --program --contract-name DkimEmail100Verifier --out-dir /tmp/dkim \
  --sol-out ../examples/dkim-email/src/DkimEmail100Verifier.sol
```

## What the AIR checks

- **Headers.** A one-hot automaton over 15 byte classes reads `H` (`parser.rs`; one table drives both the constraints and the witness). Fields are `name:value\r\n`. Exactly one `from:` and one `subject:` field, each at a line start. The last field is `dkim-signature:`; its `d=`, `s=` and `c=` tags occur once each at a tag-spec start (after the colon or a `;`, with at most one space), `l=` is rejected, and `c=` is `relaxed`, `relaxed/simple` or `relaxed/relaxed`. The From value is a bare address or `display <address>` with one `<`, and nothing after the `>`. The address has exactly one `@`, no whitespace, controls, quotes, `<`, `>`, `\`, `,` or `;`, and is lowercased. Its domain and the `d=` value (lowercased) both equal the public domain; `s=` equals the public selector. Byte classes are committed per byte and checked by one LogUp column against a period-256 table.
- **SHA-256.** Two chains of the narrow SHA-256 chip (`docs/SHA256.md`): the Subject value, whose digest equals the public command hash, and `H`. The chip's message words, `W_0` included, are bound to the byte lane, so their limbs are canonical, and the padding (`0x80`, zeros, 64-bit length, 9..72 bytes) is checked. The chip pins digest limbs only modulo `2^32`: the Subject digest equals the public command-hash limbs, which the hook keeps below `2^16`, and the header digest is re-decomposed into sign bits before the encoded-message check.
- **RSA-2048.** `s < N` (`s + t + 1 = N` with `t ≥ 0`), then 16 squarings and one multiplication by `s`, each `a·b − q·N − r = (X − 2^11)·c(X)` at the challenge `γ`, with `N(γ)` from the public limbs and `a(γ)` chained from the previous `r(γ)`. Limbs of `q`, `r` and `s` are 11 sign bits each and carries 20 sign bits. The last `r` equals `00 01 FF… 00 ‖ DigestInfo(SHA-256) ‖ SHA-256(H)`: limbs 186..24 are constants, the low 264 bits match the digest bits by RLC.
- **Commitment and nullifier.** 18 Rescue-24 permutations, 8 rows each: `C(salt, [len, 0…], 0x454d4301)` then five 24-byte address blocks (`0x454d4302`); `C(salt, 0, 0x454d4e01)` then eleven blocks of the signature padded to 264 bytes (`0x454d4e02`). The absorbed address and signature bytes are bound by RLC to the parser's address and to the RSA chip's bits of `s`.

**No wraparound.** With every limb of `a, b, q, r, N` in `[0, 2^11)`, coefficient `k` of `e = a·b − q·N − r` satisfies `|e_k| ≤ 187·2047² + 2047 = 783,571,130`. The honest carries are `c_{k−1} = −Σ_{j<k} e_j·2^{−11(k−j)}` (since `e(2^11) = 0`), so `|c_k| < 783,571,130 / 2047 < 382,800 < 2^19`; the AIR range-checks `c_k + 2^19` to 20 bits. Coefficient-wise the identity is `e_k = c_{k−1} − 2^11·c_k (mod p)`, and `|e_k − c_{k−1} + 2^11·c_k| ≤ 783,571,130 + 2^19 + 2^11·2^19 = 1,857,837,242 < p = 2,130,706,433`, so it holds over the integers, and at `X = 2^11` it gives `a·b = q·N + r` exactly.

**Challenge phase.** `γ` and `β` are drawn after the main trace commitment. The checks are polynomial identities in `γ` of degree below `2^15` and one LogUp sum over `2^14` rows against a 256-entry table; a union bound over fewer than `2^9` of them gives about 130 bits from the 155-bit challenge field, above the STARK's proven bits.

## Trace

Blocks of 256 rows run `S+ H+ KS KQ^16 KM R P+` (Subject SHA-256, header SHA-256 with the parser, `s < N`, squarings, final multiplication with the encoded-message check, Rescue, padding). Block types are committed flags fixed by transition constraints; row ranges inside a block are committed indicators pinned by one-hot periodic columns, which the verifier evaluates as Lagrange basis polynomials with one batched inversion. The SHA chip's 137 columns double as RSA sign bits and the Rescue state in other blocks.

## Measurements

Native times are whole `monad-pq-stark` runs (trace, proof, Rust verification and export) on an Apple M3 Max, with `p3-maybe-rayon/parallel` on 16 threads and without it on 1 thread. Gas is `charged_gas_max` from `scripts/bench_stark.py` on `anvil --network monad` over 3 independent proofs. All figures are measured; no browser run was made.

| Profile | FRI (log blowup, queries, grinding) | Proof | Charged gas | PCS / STARK-side execution | 16 threads | 1 thread | Peak RSS |
|---|---|---:|---:|---:|---:|---:|---:|
| 100-bit, gas-cheapest | 7, 22, `g26` | 116.1 KB | 11.23M | 3.39M / 5.93M | 2.6 s | 20.6 s | 7.9 GiB |
| 100-bit | 6, 27, `g20` | 132.4 KB | 12.02M | 3.90M / 5.93M | 1.3 s | 8.1 s | 4.0 GiB |
| 100-bit, low memory | 3, 54, `g20` | 206.7 KB | 15.99M | 6.64M / 5.94M | 0.7 s | 3.2 s | 0.55 GiB |
| 128-bit, gas-cheapest | 7, 30, `g26` | 151.0 KB | 12.72M | 4.30M / 5.93M | 2.4 s | 19.0 s | 7.9 GiB |
| 128-bit | 6, 38, `g20` | 175.9 KB | 13.96M | 5.14M / 5.94M | 1.1 s | 7.8 s | 4.0 GiB |

`g26` is query 26, OOD and batch 24, commit 20 grinding bits; `g20` is 20/20/20/16. Arity 8 and a final polynomial of 8 throughout. Proof sizes are the largest of the three.

The STARK side (about 5.93M) is mostly the constraint program. The Rescue-24 rounds are 2,846 of its 6,649 operations and cost 1.86M execution gas, measured by proving a variant of the AIR without them.

## Limits

- The Subject and `H` together use at most 43 SHA-256 blocks (about 2.5 KB of headers with a 200-byte Subject); the From address at most 120 bytes; the domain and selector 1..63 bytes.
- Emails signed with `simple` header canonicalization are out of scope.
- The modulus registry, the command format, single use of nullifiers and the recovery policy belong to the application.
