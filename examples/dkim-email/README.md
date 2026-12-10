# Reference example: DKIM email statement

A statement that an email carries a valid DKIM signature under a published RSA-2048 key, and that binds the signing domain, a command in the Subject, a salted commitment to the From address, and a nullifier. Its public inputs are layout v2 of `monad-zk-email` (279 elements). Applications define their own statements; this one shows a large AIR (four SHA-256 chains, RSA and a byte-level parser in one trace) on the core stack.

| | |
|---|---|
| Statement | Strict DKIM header parse, SHA-256 of the headers, of the Subject value, of the commitment preimage and of the nullifier preimage, RSA-2048 PKCS#1 v1.5 (`e = 65537`) |
| Circuit | `DkimAir`, 222 columns + 7 extension aux columns × 2^14 rows, 517 constraints of degree ≤ 4, 8 quotient chunks (`prover/src/examples/dkim_email`) |
| Verifier | `DkimEmail100Verifier`, 89,559 B runtime, 100-bit proven soundness; constraints run as a 4,063-op `ConstraintProgram` |
| Measured on local Monad | 118.2 KB proofs, 9.51M charged gas |

## Verify

Deploy `DkimEmail100Verifier`. The [profile](profile.json) records its `configHash()`, AIR digest, proof parameters and compiler settings. `publicInputLayout()` returns `keccak256("monad-zk-email.dkim-public-inputs.v2")`.

| Public inputs | Encoding |
|---|---|
| `[0, 187)` | RSA modulus, 11-bit limbs, least significant first |
| `187`, `[188, 209)` | domain (`d=`) length 1..63, then 3 bytes per element, big-endian, zero padded |
| `209`, `[210, 231)` | selector (`s=`), as the domain |
| `[231, 247)` | email commitment `SHA-256("MZEC" ‖ 00 00 00 02 ‖ salt ‖ len ‖ address zero-padded to 120 B)` |
| `[247, 263)` | SHA-256 of the Subject value |
| `[263, 279)` | nullifier `SHA-256("MZEN" ‖ 00 00 00 02 ‖ salt ‖ SHA-256(H))` |

Digests are 16 limbs, limb `i` the big-endian 16-bit word of bytes `2i, 2i + 1`. The salt is private; the commitment fixes it per account, so an email has one nullifier.

`DkimChallengeValues` evaluates `N(γ)` and the domain and selector byte RLCs from the public inputs, and reverts with `NonCanonicalPublicInput()` unless every modulus limb is below `2^11` (the bound the RSA chip's no-wraparound argument needs), the top limb is 2 or 3 and the modulus is odd, every digest limb is below `2^16`, and each name has length 1..63, elements below `2^24` and zero bytes past its length. The verifier itself rejects any element `≥ p`.

## Prove

`DkimInput { header, signature, modulus, salt }` holds the witness: `header` is the SHA-256 preimage of the signature (relaxed-canonical signed fields, then the `DKIM-Signature` field with an empty `b=` and no final CRLF). `derive` runs the parser and the native checks and returns the public inputs; `main_trace` builds the trace for `monad_pq_prover::aux_stark::prove`. To regenerate the verifier and two proofs of the [test emails](fixtures/README.md):

```bash
cd prover
cargo run --release --bin monad-pq-stark -- --air dkim --log-height 14 --log-blowup 7 --queries 22 \
  --max-log-arity 3 --log-final-poly 3 --query-pow 24 --ood-pow 0 --batch-pow 0 --commit-pow 0 \
  --proofs 2 --seed 42 --program --contract-name DkimEmail100Verifier --out-dir /tmp/dkim \
  --sol-out ../examples/dkim-email/src/DkimEmail100Verifier.sol
```

## What the AIR checks

- **Headers.** A one-hot automaton over 18 byte classes reads `H` (`parser.rs`; one table drives both the constraints and the witness). Fields are `name:value\r\n`. Exactly one `from:` and one `subject:` field, each at a line start. The last field is `dkim-signature:`; its `d=`, `s=` and `c=` tags occur once each at a tag-spec start (after the colon or a `;`, with at most one space, and a space allowed before and after `=`), `l=` is rejected, and `c=` is `relaxed`, `relaxed/simple` or `relaxed/relaxed`; spaces inside these three values are skipped. The From value is a bare address or `display <address>` and nothing after the `>`. An unquoted display name has no `, ; @ : > \`, controls or non-ASCII bytes; a quoted one (`"…"`) has no `\`, controls or non-ASCII bytes, so no second mailbox can precede the bound one. The address is 1..120 bytes of `0x21..0x7e` without `" ( ) , ; : < > \ [ ]`, has exactly one `@`, not first, and is lowercased. Its domain and the `d=` value (lowercased) both equal the public domain; `s=` equals the public selector. Byte classes are committed per byte and checked by one LogUp column against a period-256 table.
- **SHA-256.** Four chains of the narrow SHA-256 chip (`docs/SHA256.md`): the Subject value, whose digest equals the public command hash; `H`; the commitment preimage; and the nullifier preimage, whose digests equal the public commitment and nullifier. The chip's message words, `W_0` included, are bound to the byte lane, so their limbs are canonical, and the padding (`0x80`, zeros, 64-bit length) is checked; the commitment and nullifier preimages have fixed lengths (161 and 72 bytes), fixed prefixes, the same salt, the parser's address and its length, and the header digest's bytes. The chip pins digest limbs only modulo `2^32`: the public digests are kept below `2^16` by the hook, and the header digest is re-decomposed into sign bits before the encoded-message check.
- **RSA-2048.** The core chip (`prover/src/rsa2048`): 16 squarings and one multiplication by `s`, each `a·b − q·N − r = (X − 2^11)·c(X)` at the challenge `γ`, with `N(γ)` from the public limbs and `a(γ)` chained from the previous `r(γ)`. Limbs of `q`, `r` and `s` are 11 sign bits each and carries 20 sign bits. The last `r` equals `00 01 FF… 00 ‖ DigestInfo(SHA-256) ‖ SHA-256(H)`: limbs 186..24 are constants, the low 264 bits match the digest bits by RLC. `s` is not checked below `N`: any representative that fits the limbs gives the same result, and nothing else uses it.
- **Booleanity.** Every flag, indicator and one-hot column has an explicit pin (`layout::bool_pins`); `every_column_is_pinned` classifies every column and checks that each pin fires.

**No wraparound.** With every limb of `a, b, q, r, N` in `[0, 2^11)`, coefficient `k` of `e = a·b − q·N − r` satisfies `|e_k| ≤ 187·2047² + 2047 = 783,571,130`. The honest carries are `c_{k−1} = −Σ_{j<k} e_j·2^{−11(k−j)}` (since `e(2^11) = 0`), so `|c_k| < 783,571,130 / 2047 < 382,800 < 2^19`; the AIR range-checks `c_k + 2^19` to 20 bits. Coefficient-wise the identity is `e_k = c_{k−1} − 2^11·c_k (mod p)`, and `|e_k − c_{k−1} + 2^11·c_k| ≤ 783,571,130 + 2^19 + 2^11·2^19 = 1,857,837,242 < p = 2,130,706,433`, so it holds over the integers, and at `X = 2^11` it gives `a·b = q·N + r` exactly. Intermediate results need not be reduced below `N`: each step is an integer identity, and the last result is pinned to the encoded message.

**Challenge phase.** `γ` and `β` are drawn after the main trace commitment. The checks are polynomial identities in `γ` of degree below `2^15` and one LogUp sum over `2^14` rows against a 256-entry table; a union bound over fewer than `2^9` of them gives about 129 bits from the 154-bit challenge field, above the STARK's proven bits.

## Trace

Blocks of 256 rows run `S+ H+ KS KQ^16 KM C^3 N^2 P+` (Subject SHA-256, header SHA-256 with the parser, the signature limbs, squarings, final multiplication with the encoded-message check, the commitment and nullifier SHA-256, padding). Block types are committed flags fixed by transition constraints; row ranges inside a block are committed indicators pinned by one-hot periodic columns, which the verifier evaluates as Lagrange basis polynomials with one batched inversion. The SHA chip's 137 columns double as RSA sign bits in the `K` blocks.

## Measurements

Native times are whole `monad-pq-stark` runs (trace, proof, Rust verification and export) on an Apple M3 Max, with `p3-maybe-rayon/parallel` on 16 threads and without it on 1 thread. Gas is `charged_gas_max` from `scripts/bench_stark.py` on `anvil --network monad` over 3 independent proofs. All figures are measured; no browser run was made. Grinding is the cheapest split that reaches the target with `p3-security`'s proven (Johnson) bound for that query count.

| Profile | FRI (log blowup, queries; grinding batch/commit/OOD/query) | Proof | Charged gas | PCS / STARK-side execution | 16 threads | 1 thread | Peak RSS |
|---|---|---:|---:|---:|---:|---:|---:|
| 100-bit, gas-cheapest | 7, 22; 0/0/0/24 | 114.3 KB | 9.44M | 3.33M / 4.20M | 1.8 s | 14.6 s | 7.8 GiB |
| 100-bit | 6, 26; 0/0/0/23 | 128.3 KB | 10.10M | 3.76M / 4.20M | 1.1 s | 8.7 s | 3.9 GiB |
| 100-bit, low memory | 3, 52; 0/0/0/23 | 198.0 KB | 13.82M | 6.35M / 4.20M | 0.4 s | 3.3 s | 0.54 GiB |
| 128-bit, gas-cheapest | 7, 30; 25/18/0/25 | 151.1 KB | 10.94M | 4.26M / 4.20M | 2.7 s | 18.2 s | 7.8 GiB |
| 128-bit | 6, 38; 19/13/0/20 | 177.3 KB | 12.27M | 5.10M / 4.20M | 1.3 s | 8.6 s | 3.9 GiB |

Arity 8 and a final polynomial of 8 throughout. Proof sizes are the largest of the three. The 100-bit, gas-cheapest row misses the 10 s desktop browser target on one thread; it is kept as the server-side option.

## Limits

- The Subject and `H` together use at most 40 SHA-256 blocks: `H` up to `64·(40 − b) − 9` bytes with a `b`-block Subject (2,295 B for a Subject of up to 247 bytes); the From address at most 120 bytes; the domain and selector 1..63 bytes.
- Emails signed with `simple` header canonicalization are out of scope.
- The modulus registry, the command format, single use of nullifiers and the recovery policy belong to the application.
