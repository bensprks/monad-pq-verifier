# 07 · Binary fields with lookup tables

**Verdict.** **Drop binary-field proving for v1.**
- **Lookup tables do not make GF(2^192) cheap on Monad.** The cheapest general multiplication measured costs 1,717 gas in a pentanomial basis, and 3,224 gas in the tower basis that Flock's transcript uses. Only a table built for one fixed operand gets down to 835 gas. Memory is cheap, but every lookup still costs 29–40 gas of opcodes.
- **Flock's verifier cannot fit at any multiplication price.** It walks the whole circuit. For the withdrawal (20 chained Keccak permutations, [experiment 04](../04-keccak-circuit/)) that means 3.75M GF(2^192) products and 4.7M additions: an estimated 12.1 billion gas, 400 times Monad's 30M transaction cap. Even with free multiplication, the additions, Merkle hashing and calldata alone come to 10.6M gas, over the 8.85M withdrawal target. No carry-less-multiply precompile can rescue it.
- **No zero-knowledge binary-field PCS meets the bar.** None has proven soundness, proven zero-knowledge, a succinct verifier and code all at once (see the [survey](#zero-knowledge-binary-field-pcs-survey)).
- **The precompile goes on record for 09, with a price.** The binary WHIR opening alone is what any succinct binary-field proof system using this commitment would pay. It fits the 8.85M target only if a GF(2^192) product costs at most about 860 gas; measured kernels cost 3,224. This is worth reopening only once a succinct, zero-knowledge binary proof system exists.

## Question

From the [roadmap](../../docs/roadmap.md#07--binary-fields-with-lookup-tables-triage-track-c): can GF(2^192) arithmetic built on lookup tables in Monad's cheap memory make a binary-field verifier affordable without a carry-less multiply? And does a zero-knowledge binary-field PCS exist?

It matters because Flock is the only prover in [experiment 04](../04-keccak-circuit/) that proved the withdrawal's 20 chained permutations in about 98 KB and 0.96 s in a browser at 128 proven bits. It commits 62 times fewer bits than the KoalaBear provers. But it has no zero-knowledge, and [experiment 02](../02-field-kernels/) measured a GF(2^128) multiplication at 642 gas, against 21 for a large prime field.

## Hypothesis and stop criteria

The hypothesis: Monad charges half a gas per word of memory, so tables of carry-less products could cut a binary-field multiplication well below experiment 02's integer-multiply emulation.

**Stop.** If a binary-field verifier still costs too much for the gas targets without a carry-less-multiply precompile, binary-field proving is dropped for v1 and the precompile stays a candidate for 09. The targets are the [charter's](../../docs/charter.md): at most 100 KB of proof and 8.85M gas for the whole withdrawal transaction.

## Method

### Fields

[`bfields.py`](bfields.py) defines three fields, with reference arithmetic that every kernel is checked against. `python3 bfields.py` re-checks each definition in about a second and writes [`results/fields.json`](results/fields.json).

| Field | Modulus | Source and check |
|---|---|---|
| GF(2^128) | x^128 + x^7 + x^2 + x + 1 | GHASH's polynomial, as in experiment 02. Irreducible by Rabin's test. |
| GF(2^192), pentanomial | x^192 + x^7 + x^2 + x + 1 | This experiment: the irreducible x^192 + x^a + x^b + x^c + 1 with the smallest (a, b, c) in lexicographic order, found by search and proven irreducible by Rabin's test. A pentanomial is the sparsest choice: no trinomial of degree 192 is irreducible, by Swan's theorem for degrees divisible by 8, and `bfields.py` confirms it for all 191 of them. |
| GF(2^192), tower | y^3 + y + 1 over GF(2^64) = GF(2)[x]/(x^64 + x^4 + x^3 + x + 1) | Plonky3's `Poly192` at [`0d80373`](https://github.com/Plonky3/Plonky3/tree/0d803737b681774186cd283b1fd2d8e493655c82/binary-field/src): Flock's challenge field. A Flock verifier must compute in this basis, because its transcript hashes these coordinates. The GF(2^64) polynomial is irreducible by Rabin's test. The cubic is irreducible because it has no root in GF(2^64): its gcd with y^(2^64) − y is 1, and the control y^3 + 1 does share a root. Products also match a schoolbook cross-check. |

Every element is one 256-bit word, coefficient of x^i at bit i. A tower element a0 + a1·y + a2·y² is the integer a0 | a1·2^64 | a2·2^128.

### Multiplication designs

[`kernels.py`](kernels.py) writes one Yul object per field into `out/`. The output is generated, not committed: [`measure_kernels.py`](measure_kernels.py) regenerates it before compiling. Each design is a Yul function called eight times per loop iteration, as in experiment 02, so its gas includes a function call.

| Design | How it multiplies | Work per product, GF(2^128) / GF(2^192) | Table |
|---|---|---|---|
| `kron` | Experiment 02's Kronecker method: five interleaved residue-class masks, integer `MUL`s on spaced bits. GF(2^128) imports experiment 02's function unchanged. GF(2^192) multiplies the 192-bit x by each 64-bit third of y. | 25 / 75 `MUL`s | none |
| `c4` | 4-bit windowed comb. Builds clmul(x, u) for u < 16 in memory, then consumes y a nibble at a time. | 32 / 48 lookups, plus 16 entries written | 16 words, rebuilt for every product |
| `c4f` | The same comb, with one operand fixed and its table set up once | 32 / 48 lookups | 16 words (512 B), once |
| `c8f` | 8-bit comb with one operand fixed: clmul(s, u) for u < 256 | 16 / 24 lookups | 256 words (8 KiB), once |
| `t8` | One global table of every 8×8-bit carry-less product, two bytes per entry | 256 / 576 lookups | 65,536 entries (128 KiB), once |
| `reduce` | The reduction alone, so it can be counted separately. GF(2^128) is experiment 02's; GF(2^192) folds bits 192–382 with x^192 = x^7 + x^2 + x + 1, then the at most 6 bits that spill. | | |

The tower field has its own Kronecker kernel. Its 64×64-bit limb products are 127 bits wide, so only two fit in a word, packed 128 bits apart. The nine schoolbook products then take five passes of 25 `MUL`s (125), against 75 in the pentanomial basis. The kernel then folds y^3 = y + 1 and reduces each coordinate modulo the GF(2^64) polynomial. `mul_base` multiplies a GF(2^192) element by a GF(2^64) one (50 `MUL`s), the mixed product of WHIR's first fold.

**Table setup, measured both ways.** A calldata byte selects the setup:
- **Generated at runtime.** `c4f` uses three shifts and eleven XORs. `c8f` doubles entry u into entry 2u and adds s for entry 2u + 1: one shift or one XOR per entry. `t8` builds row a from row a/2: its first word is a doubling, and the other fifteen take one XOR each, in Gray-code order.
- **Copied from code.**
  - The `c4f` and `c8f` tables are embedded in the kernel contract's own code and copied with `CODECOPY`. That works only for an operand fixed when the code is written, such as a constant of the verifier. The GF(2^192) kernel contract, with both tables, is 26,499 bytes, well inside the 128 KiB limit.
  - The `t8` table is 131,072 bytes, exactly Monad's whole code limit, so it cannot share a contract with a verifier. It is deployed as a second contract holding nothing but the table, and copied with `EXTCODECOPY`.

**Measurement.** The method is [experiment 02's](../02-field-kernels/), on `anvil --network monad`, with solc 0.8.30 (`--strict-assembly --optimize --optimize-runs 1000000 --evm-version prague`). Each kernel is compiled twice, with solc's default Yul optimizer and with its step sequence emptied (`--yul-optimizations ':'`), and the cheaper result is reported.
- **Correctness.** For every kernel and setup mode, at n = 0, 2 and 3, `eth_call` must return bfields.py's value for the same input.
- **Gas per product.** Each kernel runs as real transactions at n1, 2·n1 and 3·n1 iterations, then for 20 more random inputs at 3·n1. The slope of execution gas in n, minus the empty loop's slope, divided by 8, is the gas per product. Table kernels run with the table generated.
- **Setup gas.** The same kernel at n = 0, in each setup mode, after an empty pad loop that lifts execution above the calldata floor. Setup gas is the difference from the run without setup. Nothing else in those transactions differs, so it includes the memory expansion for the table.

### The verifier estimate

There is no Solidity Flock verifier, so the verifier is an estimate: operation counts read from the verifier experiment 04 runs, priced at the kernels measured here.
- [`flock_counts/`](flock_counts) builds experiment 04's Flock circuits with experiment 04's own crate, unchanged, and reruns its soundness search. It writes the gate counts and the WHIR schedule to [`results/flock_counts.json`](results/flock_counts.json). It never proves.
- [`price.py`](price.py) turns those counts into operations and gas, and writes [`results/estimate.json`](results/estimate.json).

The counts follow Plonky3 at `0d80373`:
- **The lincheck** (`flock/src/lincheck/verifier.rs`, lines 79–88). It is where Flock's verifier spends its time.
  - It builds two tables, `eq_inner` and `columns`, of 2^(k−6) × 64 entries each, with k = 20 at N = 20. Each costs one product per entry, plus 2^(k−6) for the equality table.
  - `walk_rows` (`flock/src/circuit/mod.rs`, line 258) then visits every gate once. Each committed row does `form += eq_inner[row] * (a + alpha * b)`: two products and two additions. Each XOR gate adds two wire values.
  - This walk is linear in the circuit. The verifier is not succinct.
- **The zerocheck** (`flock/src/zerocheck/verifier.rs`): an interpolation over the 64-point skip domain, then three products per round.
- **The binary WHIR opening** (`whir/src/pcs/verifier/mod.rs`, `binary-pcs/src/whir/domain.rs`). The schedule is experiment 04's: 83 queries folding 2^6 GF(2^64) entries, then 49 folding 2^4 GF(2^192) entries.
  - Each query costs a Merkle path and a row fold.
  - Each query point has GF(2^64) coordinates, one squaring each.
  - At the final point, the verifier evaluates one equality product per query and per out-of-domain sample.
  - The bit ring switch's closing weight and the transcript's own Keccak calls are not counted, so this figure is a lower bound.

**Pricing.**
- **Products** are priced at the tower kernels: 3,224 gas extension by extension, 1,467 for GF(2^64) by extension.
- **Additions** are priced at experiment 02's measured GF(2^128) addition, 1.875 gas. That is below the 3-gas `XOR` opcode, because solc merges the benchmark's dependent XORs. A real addition also loads and stores its operands, so this price is a floor.
- **Merkle steps** cost experiment 02's measured 121 gas. Leaves cost Keccak plus a calldata copy, at experiment 01's opcode prices.
- **Calldata** is experiment 04's 97,904-byte proof, every byte counted as nonzero.

### The survey

Papers and code were read directly: ePrint, Plonky3 at `0d80373`, Binius64, the leanPCS draft, and the Flock repository. ePrint's PDF downloads returned a Cloudflare challenge, which was not bypassed. The PDFs were read instead from Internet Archive snapshots and from authors' own copies. Where a snapshot predates the latest revision, or only the abstract could be read, the table says so.

## Results

### Multiplication on Monad

Gas per product from the cheaper of the two solc configurations, which was the emptied step sequence in every case. Raw output: `results/raw/` (regenerated, not committed). Summary: [`results/kernels.json`](results/kernels.json).

| Field | Design | Gas per product | Setup, generated | Setup, copied | Break-even, generated / copied |
|---|---|--:|--:|--:|--:|
| GF(2^128) | `kron` | **641.8** | – | – | – |
| GF(2^128) | `c4` | 1,239.8 | – | – | – |
| GF(2^128) | `c4f` | 1,005.8 | 231 | 78 (`CODECOPY`) | never |
| GF(2^128) | `c8f` | **573.8** | 4,332 | 918 (`CODECOPY`) | 64 / 14 |
| GF(2^128) | `t8` | 10,424.8 | 137,499 | 24,461 (`EXTCODECOPY`) | never |
| GF(2^128) | reduction alone | 130.5 | – | – | – |
| GF(2^192) | `kron` | 1,803.8 | – | – | – |
| GF(2^192) | `c4` | **1,716.8** | – | – | – |
| GF(2^192) | `c4f` | 1,482.8 | 231 | 78 (`CODECOPY`) | 1 / 1 |
| GF(2^192) | `c8f` | **834.8** | 4,332 | 918 (`CODECOPY`) | 5 / 2 |
| GF(2^192) | `t8` | 23,127.8 | 137,499 | 24,461 (`EXTCODECOPY`) | never |
| GF(2^192) | reduction alone | 143.2 | – | – | – |
| GF(2^192) tower (Flock) | `kron` | **3,223.8** | – | – | – |
| GF(2^192) tower (Flock) | GF(2^64) × GF(2^192) | 1,466.9 | – | – | – |

Break-even is the number of products after which a one-time table beats the cheapest design of the same field that needs no setup. For GF(2^128) that is `kron`; for GF(2^192) it is `c4`, whose small table is rebuilt inside every product. Every kernel matched the reference. Execution gas was exactly linear in n (residual 0), and identical across the 20 random inputs and across setup runs (spread 0).

- **Kronecker is reproduced exactly.** GF(2^128) `kron` measures 641.75 gas, experiment 02's figure to the quarter-gas, with the same function.
- **Tables do not beat it for a general product.** In GF(2^192) the 4-bit comb saves 5% over Kronecker, 1,717 against 1,804 gas. Memory is not the cost; opcodes are.
  - Each lookup extracts a window, indexes, loads, shifts and XORs. That comes to about 29 gas per lookup in `c8f` (835 gas for 24 lookups, less the 143-gas reduction).
  - The global 8×8 table needs one lookup per byte pair, at about 40 gas each: 13 to 16 times Kronecker. It never breaks even.
- **Only a fixed operand halves the cost.**
  - `c8f` multiplies by a fixed GF(2^192) element for 835 gas, after a table set up once. That takes 4,332 gas to generate, or 918 to copy if the operand is a constant of the verifier. Generated, it pays for itself after five products.
  - Verifiers do have such operands: a fold multiplies every query's row by the same challenges.
  - But `c8f` relies on carry-less multiplication being linear in each operand in the polynomial basis. It does not apply as is to Flock's tower basis.
- **Reduction is a small share.** It costs 131 gas in GF(2^128) and 143 in GF(2^192), against products of 574–1,804 gas.
- **The tower basis costs 1.8 times the pentanomial one.** Flock's transcript forces that basis. Its Kronecker product needs 125 `MUL`s against 75, and costs 3,224 gas against 1,804.
- **Setup and the code limit.**
  - The 512-byte and 8 KiB comb tables fit in code beside a verifier.
  - The 8×8 table fills a whole 131,072-byte contract. Deploying it cost 28,344,266 gas, once. Copying it costs 24,461 gas per transaction: 10,100 for the cold account, plus the copy and 2,048 of memory expansion.
  - Generating that table at runtime costs 137,499 gas, so copying it is 5.6 times cheaper. For the small tables both ways are cheap, and copying wins only for constants.

### Flock's verifier for the withdrawal: an estimate

Withdrawal statement: experiment 04's `flock-chain-r8`, 20 chained permutations, C1–C5, rate 1/8, 127.96 proven bits, a 97,904-byte proof.
- **As built** follows Plonky3's verifier, tables included.
- **Rows only** keeps only the two products per committed row that any implementation of the lincheck must do. It adds the zerocheck and the opening, but no tables, so it is a lower bound for Flock's PIOP.

Execution gas, from [`results/estimate.json`](results/estimate.json):

| Statement | Count | Products | Additions | Products at measured tower kernels | Every product at 835 gas | Products free |
|---|---|--:|--:|--:|--:|--:|
| Chain, N = 20 (the withdrawal) | as built | 3,754,878 | 4,706,265 | **12.11B** | 3.14B | 9.0M |
| Chain, N = 20 (the withdrawal) | rows only | 1,624,960 | 4,706,265 | 5.24B | 1.37B | 9.0M |
| Chain, N = 16 | as built | 3,431,270 | 3,764,293 | 11.06B | 2.87B | 7.2M |
| Chain, N = 64 | as built | 13,707,168 | 15,067,957 | 44.21B | 11.47B | 28.5M |
| Batch of 32 permutations, C1 only (not the withdrawal) | as built | 225,801 | 235,738 | 0.72B | 0.19B | 0.6M |

Where the withdrawal's work comes from:
- 808,249 committed rows: 787,475 AND gates, 20,518 input bits and 256 output copies.
- 3,089,767 XOR gates.
- Two 2^20-entry tables of 1,064,959 products each.
- Of the 3.75M products, the binary WHIR opening contributes only 8,227 and the zerocheck 235.

Two more obstacles stand even before gas:
- **Memory.** The two tables hold 2^20 elements each, 32 MiB each at a word per element. Monad caps a transaction at 8 MiB of memory ([experiment 01](../01-monad-cost-model/)). The verifier's wire vector holds one value per gate, 3.9M of them.
- **Code.** The verifier must know every gate. 3.9M gates cannot fit in 128 KiB, so it would have to regenerate Keccak's wiring procedurally.

The "rows only" line assumes both problems are solved by streaming. It still needs 5.2 billion gas.

### What a precompile would have to cost

The largest gas per GF(2^192) product that keeps a transaction within budget, all other work priced as above. A product through a precompile costs at least 128 gas of `STATICCALL` overhead on top of the precompile's own charge (experiment 01).

| Verifier | Products | Gas besides products | Fits 8.85M at | Fits the 30M cap at |
|---|--:|--:|--:|--:|
| Flock withdrawal, as built | 3,754,878 | 10.60M | **no price** | ≤ 5.2 gas |
| Flock withdrawal, lincheck rows alone | 1,616,498 | 10.41M | **no price** | ≤ 12.1 gas |
| Flock batch, C1 only (not the withdrawal) | 225,801 | 2.20M | ≤ 29.4 gas | ≤ 123 gas |
| Binary WHIR opening alone (rate 1/8, 128 bits) | 8,227 | 1.77M | **≤ 860 gas** | – |

- **Flock's withdrawal verifier cannot fit at any price.** Its additions and calldata alone exceed the 8.85M target. Even the 30M cap needs under 13 gas a product, below anything a precompile call can cost. An opcode would have to be priced near `MULMOD`'s 8 gas.
- **The opening alone is the figure for 09.** It is the floor of any succinct binary-field proof system that commits with this binary WHIR. It fits the target if a product costs under about 860 gas, call included. Measured kernels give 21.1M gas for the whole transaction. A carry-less-multiply precompile in the low hundreds of gas would bring it under the target.
- **No such succinct system exists.** Flock's PIOP walks the circuit. Binius64's verifier is "not yet succinct" by its own spec (see the survey). So the precompile is a candidate for 09, not a reason to keep binary fields in v1.

### Zero-knowledge binary-field PCS survey

Status as of 2026-12-07. ZK: **proven** = claimed and proven in a paper; **code** = implemented; **planned**; **none**.

| Scheme | Setting | Soundness | Zero-knowledge | Code | Usable today? |
|---|---|---|---|---|---|
| Binius, DP25 ([ePrint 2023/1784](https://eprint.iacr.org/2023/1784), EUROCRYPT 2025) | Binary towers | Proven, unique decoding | None | IrreducibleOSS/binius, archived, Apache-2.0 | No ZK |
| FRI-Binius, DP24 ([ePrint 2024/504](https://eprint.iacr.org/2024/504)) | Ring switching plus binary BaseFold | Proven, unique decoding only | None | Continues in Binius64 | No ZK |
| ZK binary BaseFold, Diamond ([ePrint 2025/1015](https://eprint.iacr.org/2025/1015)) | Large binary field only; ring switching left as future work (§5) | Thm 4.2 is a proof sketch | **Proven**: perfect HVZK in the IOP model (Thm 4.3, full proof) | None in the paper | Best proven ZK core, but a short note, soundness sketched, and no small-field commitments |
| Binius64 ([binius-zk/binius64](https://github.com/binius-zk/binius64) @ `487127b4`; [spec](https://www.binius.xyz/spec.pdf), 2026-11-16) | Binary, GHASH challenges | `SECURITY_BITS = 96` in the verifier, unique-decoding query count | **Code**: batched ZK BaseFold, wrapped in a ZK Spartan. The spec's argument defers the proof of Lemma 7.2 | Apache-2.0 or MIT | No: 96 bits, unaudited, and the verifier is "not yet succinct" (spec §1) |
| Ligerito ([ePrint 2025/1187](https://eprint.iacr.org/2025/1187)) | Any code with easy generator rows, benchmarked on GF(2^128) | Unique decoding | None | Ligerito.jl has no license file; a third-party Rust crate is MIT | No ZK |
| Blaze ([ePrint 2024/1609](https://eprint.iacr.org/2024/1609)) | RAA codes over GF(2) | Unique decoding; a conjecture only for punctured codes | None: "does not guarantee any hiding properties" (Remark 2) | No implementation found | No ZK |
| ZK-WHIR, Chiesa–Fenzi–Weissenberg ([ePrint 2026/391](https://eprint.iacr.org/2026/391)) | Code-agnostic | Proven, list decoding | **Proven, odd characteristic only**: every ZK statement assumes char(F) ≠ 2, because the sumcheck masks cancel in characteristic 2. Version of 2026-02-25 read; the 2026-11-16 revision was not | Plonky3's `HidingWhirPcs` requires a prime field | Not for binary fields |
| leanPCS draft ([@`38432076`](https://github.com/leanEthereum/leanPCS/blob/38432076ad4b8154f427f4e0eb851e8f799d8dc3/eip-draft_leanPCS.md)) | GF(2^128) | WHIR with Johnson-regime bounds | **Planned**: "Version 1 is not specified here yet"; its GF(2^192) prototype "is not zero knowledge yet" | MIT or Apache-2.0 | No |
| Plonky3 `binary-pcs` @ `0d80373` | Cantor additive RS over GF(2^128) | Unique decoding | Main PCS: none ("Binding, not hiding"). `zk` module: **code** | MIT or Apache-2.0 | No: the `zk` module is a reference that sends the whole masked polynomial, so it is not succinct. Its security arguments exist only in `src/zk/security.rs`, as "new classical-ROM arguments, not published certification" |
| Flock ([ePrint 2026/1329](https://eprint.iacr.org/2026/1329)) | GF(2^128), Ligerito plus ring switching (Plonky3's port: binary WHIR) | 100-bit; Johnson regime sketched in App. C | None: "currently only offers succinctness and not zero-knowledge" | succinctlabs/flock, Apache-2.0 or MIT | No ZK |
| BinarySpartan ([ePrint 2026/1656](https://eprint.iacr.org/2026/1656)) | Binary, Ligerito plus ring switching | Unknown | Unknown: abstract only, full text unreadable | No repository found | Unknown |

Two other independent findings:
- **Libra-style sumcheck masking fails in characteristic 2.** Binius64's spec (§6.3.1, App. D) shows this and gives a masked check that works in every characteristic. It independently confirms ZK-WHIR's char(F) ≠ 2 restriction.
- **Possible routes, not verified.**
  - Two newer notes may close the ring-switching gap of ePrint 2025/1015, but only their abstracts could be read: Kochergin, "A note on zero-knowledge ring switching" ([ePrint 2026/2754](https://eprint.iacr.org/2026/2754)), and SmallWood+ ([ePrint 2026/2880](https://eprint.iacr.org/2026/2880)). [Experiment 06](../06-smallwood-plus/) estimates SmallWood+'s verifier for the withdrawal at no less than about 120M gas, for the same reason Flock's fails here: it evaluates the circuit's wiring itself.
  - VEIL ([ePrint 2026/683](https://eprint.iacr.org/2026/683)) is a generic ZK compiler with a prime-field proof of concept only.

## Security

This experiment measures arithmetic and counts operations; it produces no proofs. The statement priced is experiment 04's: Flock at the 128 profile, 127.96 proven bits, Johnson regime, rate 1/8, not zero-knowledge. That is derived in [experiment 04](../04-keccak-circuit/#security) and reproduced by `flock_counts`, which reruns experiment 04's own soundness search. The quantum figures are experiment 04's too. Zero-knowledge is the gap: the survey finds no binary-field PCS that would close it under [security](../../docs/security.md)'s bar of proven bounds and full zero-knowledge.

Kernel correctness rests on agreement with `bfields.py`'s reference arithmetic. That reference is itself checked against the field axioms, a^(2^n − 1) = 1, and, for the tower, a second multiplication algorithm.

## Not measured

- **No verifier was written or run on chain.** The Flock figures are estimates: operation counts priced at measured kernels. The counts come from reading Plonky3's verifier and from experiment 04's circuits. They were not instrumented.
- **The opening's count leaves out** the bit ring switch's closing weight and the transcript's Keccak calls, so it is a lower bound.
- **A fixed-operand table for the tower basis was not built.** In the tower basis, multiplying by a fixed s is a GF(2)-linear map. It could be tabulated byte by byte: 24 tables of 256 words, 24 lookups, no reduction. It would help WHIR's folds, which reuse the same challenges, but not Flock's lincheck.
- **No hand-written bytecode.** Kernels are compiled Yul. Better scheduling would shave constant factors, not the 400× gap.
- **No prover was run.** No step of this experiment needed timing.
- **Some sources were only partly read.** ePrint revisions newer than the archived snapshots, the full texts of 2026/1656, 2026/2754 and 2026/2880, and Hashcaster were not read.

## Reproduce

```bash
./run.sh
```

About six minutes: two seconds for the field checks, about 30 s to build `flock_counts` (it fetches Plonky3 at `0d80373` on first build), about five minutes of transactions on local Monad, and a second to price. It needs Foundry 1.9.0, solc 0.8.30 and Rust 1.96.0; [`run.sh`](run.sh) says where each comes from.
