# 04 · Keccak in the circuit

**Verdict.** Keccak in a KoalaBear AIR or R1CS commits 2^21 field elements at N = 20 (2^23 at N = 64), and that is the witness experiment 03 has to open. Every approach but ProveKit proves N = 20 on a single browser thread within the 10 s target, and within the 5 s stretch goal. Only Plonky3's `uni-stark` is also zero-knowledge at 128 proven bits (0.54 s, with a 1.6 MB FRI proof); without ZK, `multi-stark` with WHIR gives 373 KB in 1.2 s and Flock 98 KB in 0.96 s.

## Question

What is the cheapest way to prove [`keccak-xN`](../../workloads/keccak-xN.md) (N Keccak-f[1600] permutations chained along a private 4-ary Merkle path, N = 16, 20, 64) for the client and for proof size? The answer also fixes the witness size experiment 03 has to open, which decides the rates 03 can afford.

## Hypothesis and stop criteria

The roadmap expected the wide Keccak AIR to be fast but large (Quantum Pools measured 0.7–3 MB under FRI), and a GKR circuit that commits only input and output states to shrink the committed witness by one or two orders of magnitude. Flock is the reference for what a binary-field prover does without ZK.

**Browser target and stop rule.** The browser target is at most 10 s on an M3-class laptop, with 5 s as a stretch goal ([charter decision 6](../../docs/charter.md#decisions)). WASM SIMD and Web Workers are allowed, so multi-threaded Chromium is the primary environment and the single-threaded time is logged as the fallback ([metrics](../../docs/metrics.md#on-the-client)). An approach over the 10 s target in the browser at N = 20 is dropped.

This experiment was planned against a 5 s limit and measured only the single-threaded fallback. Every approach that is kept meets the target, and the stretch goal, on that one thread.

## Method

**Workload.** [`workloads/keccak-xN.md`](../../workloads/keccak-xN.md), written before any prover:
- N permutations (C1),
- padding and a zero capacity on every input (C2),
- a private one-hot position per node (C3),
- each digest wired into the next input at that position (C4),
- the last digest equal to the public root (C5).

Every prover takes its witness from [`common/keccak-xn`](common/keccak-xn) (seed `0x6b656363616b784e`), so all of them prove the same statement. Each report says which of C1–C5 the approach constrains. One that proves only C1 is labelled **permutations only**.

**Approaches.** Each is a small crate in [`provers/`](provers/) with the same CLI, WASM entry point and JSON report ([contract](provers/README.md)). Upstream code is a Cargo dependency pinned by git revision, or is cloned at a pinned commit into a gitignored `scratch/`. None is copied into this repository.

| Crate | What it proves | Upstream, pinned |
|---|---|---|
| [`plonky3`](provers/plonky3) `uni` | `keccak-air` (2,633 columns, 24 rows per permutation) plus 4 private selector columns and 3 preprocessed columns. All wiring is degree ≤ 3 transition and boundary constraints. Proved with `uni-stark` and hiding FRI. | Plonky3 `0d80373` (2026-10-26) |
| [`plonky3`](provers/plonky3) `multi` | The same AIR under `multi-stark` (zerocheck and sumcheck over the trace stacked into one multilinear) with WHIR. | Plonky3 `0d80373` |
| [`flock`](provers/flock) `chain` | The whole chain as one Flock instance: Boolean R1CS over GF(2), witness bits packed into GF(2^64) and committed with binary WHIR. Wiring is wire reuse plus a one-hot mux (1,025 ANDs per node, +2.7%). | Plonky3 `0d80373` (`p3-flock`) |
| [`flock`](provers/flock) `batch` | Upstream's `KeccakF1600` gadget on 2^⌈log₂N⌉ independent instances. Permutations only; the layout of the Quantum Pools browser figure. | Plonky3 `0d80373` |
| [`keccacheck`](provers/keccacheck) | reilabs' GKR for Keccak over BN254's scalar field, with a WHIR commitment to the input bits. Only the inner proof; no Groth16 wrapper. Permutations only (C1, and C5 checked by the verifier against revealed outputs). | reilabs/keccacheck `ec20ea4` with a 30-line [patch](provers/keccacheck/keccacheck.patch) (WASM timer, configurable security level), reilabs/circuit_whir `a64f6dd` |
| [`spartan-whir`](provers/spartan-whir) | The chain as one bit-level R1CS that we generate: every variable is Boolean, θ parities by carry bits, χ as one product per bit, and ρ, π, ι and C2 folded into linear combinations. About 141k constraints per permutation, plus 53 per link for C3–C4. Proved with Spartan and WHIR over KoalaBear (quintic). Its Keccak engine has no commitment scheme at this revision, so Merkle and Fiat–Shamir use Poseidon2. | ethereum/spartan-whir `14d6da4` (no license file, so it is used only as a dependency), Client-Side-Proving/Plonky3 fork `458ef54` |
| [`provekit`](provers/provekit) | The chain in Noir ([`circuit/`](provers/provekit/circuit)), compiled by ProveKit to R1CS: u32 half-lanes, with XOR and AND as byte lookups in one LogUp table, and rotations as hinted, range-checked splits. About 81k constraints per permutation after Gaussian elimination. ProveKit cannot lower Noir's `keccakf1600` black box, so the permutation is written out. Spartan and WHIR over BN254 Fr with Keccak-256 Merkle trees. | worldfnd/provekit `893f6d5` (MIT), worldfnd/whir `d2b1652`, Noir `v1.0.0-beta.26` |

The Plonky3 `gkr` crate at this revision is a product-tree GKR (grand products for lookups and permutation arguments). It has no layered-circuit GKR that could carry Keccak, so keccacheck is the only GKR approach measured.

**Security settings.** Every configuration is sized for the profile in the proven regime (Johnson bound or unique decoding), with 256-bit Keccak digests wherever the approach allows. The Johnson-regime bounds rest on BCHKS25 ([ePrint 2025/2055](https://eprint.iacr.org/2025/2055)) and DKT26 ([ePrint 2026/2056](https://eprint.iacr.org/2026/2056)), which count as proven ([security](../../docs/security.md#proven)). Profile 128 means at least 128 bits of proven IOP soundness; the Fiat–Shamir-compiled figure is given alongside it ([Security](#security)). Where an upstream default relies on a conjecture, that default is replaced and the report says so. Field and extension per profile:
- Plonky3: KoalaBear, degree 8 (247 bits) at 128 and degree 4 (123 bits) at 100.
- Flock: GF(2^64), challenges in GF(2^192).
- keccacheck and ProveKit: BN254 Fr.
- spartan-whir: KoalaBear quintic (155 bits).

Each report carries its soundness derivation. [Security](#security) summarises them.

**Rates.** Each approach is measured at upstream's default rate, plus one lower rate where that buys proof size cheaply. Rate is the main proof-size lever, and 03 will tune it.

**Measurements.** [`bench.py`](bench.py) runs everything strictly one at a time on an Apple M3 Max (16 cores, 48 GB, macOS 27.2), on AC power with nothing else heavy running:
- **Environments.** `native-16t`, `native-1t` and `wasm-node-1t` for every N, plus `wasm-chromium-1t` at N = 20 (and at N = 128 for Flock batch, to compare with Quantum Pools).
- **Runs.** Each environment gets five runs after one warm-up. The exception is ProveKit in WASM (Node and Chromium): two runs and no warm-up, since each run takes about 40 s. Every run is a fresh process or a fresh browser page.
- **Prover time.** Witness generation plus proving, including proof serialization, from the prover's own clock. Circuit construction and key setup are excluded, since they happen once per N. The end-to-end time is recorded too: the whole process natively (`process_wall_ms`) and the whole exported call in WASM (`call_wall_ms`).
- **Memory.** Native is peak RSS from `/usr/bin/time -l`. WASM is the module's linear-memory high-water mark: linear memory only grows, so its final size is the peak.
- **Proof bytes.** The serialized proof alone, without public inputs.
- **Committed elements.** Every committed polynomial or vector in base-field elements before Reed–Solomon encoding, summed over commitments. Public preprocessed columns are listed separately.
- **Builds.** WASM builds are single-threaded `wasm32-unknown-unknown` (Rust 1.96.0, wasm-bindgen 0.2.130) without SIMD. Node is v26; Chromium is Playwright's headless shell 1248.
- **Native timing script.** `harness/measure_prover.py` keeps only the last 2 KB of a command's output, and these reports are larger. So [`measure_native.py`](measure_native.py) applies the same method (fresh process, warm-up, median and p95, peak RSS) and keeps every run's report. [`wasm/measure_wasm.py`](wasm/measure_wasm.py) does the same for WASM, running [`wasm/run-once.mjs`](wasm/run-once.mjs) once per run.
- **Results.** Each unit (variant, N, environment) writes a full report to `results/raw/`, which is not committed: `run.sh` regenerates it. [`summarize.py`](summarize.py) condenses the reports into [`results/summary.json`](results/summary.json), one record per variant and N with every environment's times, memory, load average and date, and into [`results/tables.md`](results/tables.md). The machine, commit and toolchains are listed at the end of `tables.md`.

**Correctness checks.** Every measured proof is verified in the same run (`all_verified` for every environment in `summary.json`).
- The Plonky3 crate's tests prove and verify an honest chain end to end under both backends. They also check that a wrong root and an unchained input are rejected: in release builds by the verifier, in debug builds by the prover's own constraint check.
- AIR-level tests cover a wrong position, a missing selector and bad padding.
- ProveKit was cross-checked once by hand with the crate's `prove-bytes` and `verify` subcommands and its WASM `verify_bytes`. A proof from the WASM build verifies natively and in upstream's `provekit-cli verify`, a native proof verifies in WASM, and a proof with one flipped byte is rejected. This needs the `provekit_ntt` feature on wasm32 too (see [`Cargo.toml`](provers/provekit/Cargo.toml)): without it the WASM build picks different WHIR codeword lengths and rejects keys prepared natively.
- At this Plonky3 revision, the debug constraint builder panics when a constraint reads a next-row column that was not declared ([Plonky3#2585](https://github.com/Plonky3/Plonky3/pull/2585)). The tests therefore also confirm the 228 next-row columns the AIR declares for `multi-stark`.

## Results

All times are medians of five runs, or of two for ProveKit in WASM. [`results/tables.md`](results/tables.md) has every variant at every N in every environment, and [`results/summary.json`](results/summary.json) has the same figures as data. Flock's units were re-timed at commit `ffc24d9`, once its bound counted the digest's collision term (see [Flock](#flock-not-zk)); every other unit ran at `2d97647`. The 1-minute load average stayed between 1.9 and 7.8; its peaks come right after 16-thread units, whose own threads raise it. A brief single-core job ran for about 10 s at 11:26–11:28 UTC on 2026-12-07, overlapping the two single-threaded units of `plonky3-multi-r2-p100-d4` at N = 20. Their runs spread 1.7% and 2.5%, in line with neighbouring units, and the Node median is within 0.4% of the Chromium unit that followed.

### N = 20, single-threaded in headless Chromium

Profile 128 unless noted. Proven bits are interactive figures. The Fiat–Shamir figure is 127.3 bits for a 128-bit IOP and 128.0 for `multi-stark` and Flock ([Security](#security)). Prover time is witness plus proving; memory is the WASM module's peak.

| Approach (variant) | Statement | ZK | Proven bits | Committed witness | Proof | Prover time | WASM memory | Native, 16 threads |
|---|---|---|---:|---:|---:|---:|---:|---:|
| Plonky3 `uni-stark`, rate 1/4 (`plonky3-uni-r4`) | C1–C5 | yes | 128 | 2^21.4 × 31 bit | 1.63 MB | 0.54 s | 68 MiB | 41 ms |
| Plonky3 `uni-stark`, rate 1/2 (`plonky3-uni-r2`) | C1–C5 | yes | 128 | 2^21.4 × 31 bit | 3.01 MB | 0.53 s | 88 MiB | 41 ms |
| Plonky3 `multi-stark`, rate 1/2 (`plonky3-multi-r2`) | C1–C5 | no | 128.0 | 2^21 × 31 bit | 373 KB | 1.19 s | 139 MiB | 96 ms |
| Plonky3 `multi-stark`, rate 1/4 (`plonky3-multi-r4`) | C1–C5 | no | 128.0 | 2^21 × 31 bit | 300 KB | 1.65 s | 237 MiB | 133 ms |
| Flock, whole chain, rate 1/8 (`flock-chain-r8`) | C1–C5 | no | 128.0 | 2^14 × 64 bit | 98 KB | 0.96 s | 294 MiB | 70 ms |
| Flock, 32 independent permutations, rate 1/8 (`flock-batch-r8`) | C1 only | no | 128.0 | 2^15 × 64 bit | 96 KB | 0.23 s | 22 MiB | 15 ms |
| spartan-whir, profile 100 (`spartan-whir-p100`) | C1–C5 | no | 100 | 2^21 × 31 bit | 110 KB | 2.37 s | 1,419 MiB | 248 ms |
| spartan-whir, best effort at 128 (`spartan-whir-p128`) | C1–C5 | no | 119 | 2^21 × 31 bit | 131 KB | 2.41 s | 1,419 MiB | 252 ms |
| spartan-whir, full ZK, profile 100 (`spartan-whir-zk-p100`) | C1–C5 | yes | 100 | 2^21 × 31 bit | 884 KB | 2.80 s | 1,492 MiB | 285 ms |
| keccacheck (`keccacheck`) | C1, C5 | no | none | 51,200 × 254 bit | 1.25 MB | 3.20 s | 14 MiB | 556 ms |
| ProveKit (`provekit`) | C1–C5 | partial | 128 | 2^22 × 254 bit | 589 KB | **39.1 s** | 2,376 MiB | 1.47 s |
| Plonky3 `multi-stark`, profile 100, degree 4 (`plonky3-multi-r2-p100-d4`) | C1–C5 | no | 100.2 | 2^21 × 31 bit | 215 KB | **26.7 s** | 96 MiB | 1.11 s |

**Against the browser target.** These are single-threaded figures without SIMD, the fallback. Two configurations are over 10 s and dropped:
- **ProveKit**, at 39.1 s, four times the target. Its browser build is also a 47 MB gzipped download (the N = 20 proving key is embedded), and it needs 2.4 GB of the 4 GiB wasm32 can address. Multi-threaded WASM was not measured; natively, 16 threads prove 5.1 times faster than one.
- **Plonky3 `multi-stark` at profile 100 with the degree-4 field**, at 26.7 s. The 123-bit field forces 24 bits of grinding per WHIR round. With the degree-8 field, profile 100 needs only the 16 bits used at 128 and proves natively in 93 ms; that is the setting to use.

Everything else is within the 10 s target and the 5 s stretch goal on one thread. spartan-whir is closest: its prover takes 2.4 s, but the whole call, including R1CS construction and key setup, takes 4.8 s.

**Profile 100.** The proof sizes fall to 1.60 MB (`uni-stark`, rate 1/4), 166 KB (Flock chain, rate 1/2), 1.02 MB (keccacheck) and 455 KB (ProveKit, native only). Prover times change little: `uni-stark` is about 18% faster, the others within 6%.

**Where `multi-stark`'s proof goes.** At rate 1/4 and N = 20, the 300 KB proof is a 253 KB main opening, a 45 KB preprocessed opening and a 1.2 KB zerocheck sumcheck. Two parts are avoidable, 137 KB together, or 46% of the proof:
- **The preprocessed opening, 45 KB** (52 KB at rate 1/2). The three fixed columns (`chain`, `active`, `root`) get a WHIR opening of their own. They depend only on N, so they could be batched into the main opening or evaluated by the verifier.
- **The column evaluations, 92 KB of the main opening**, the same at every rate and N. The prover sends every column's value at the sumcheck point, 2,637 at the current row and 228 at the next, each in the degree-8 extension. This grows with the AIR's width, so a narrower Keccak AIR would shrink it.

The remaining 162 KB is WHIR's own transcript: queries, Merkle paths and sumcheck rounds. The split of the main opening comes from one later run of the same prover; proof sizes here are deterministic.

### Committed witness, for experiment 03

Elements committed before Reed–Solomon encoding, summed over commitments. AIR and R1CS witnesses are padded to a power of two, so N = 16 and N = 20 commit the same.

| Approach | N = 16 | N = 20 | N = 64 | Bits at N = 20 |
|---|---:|---:|---:|---:|
| Plonky3 `multi-stark` (trace stacked into one multilinear) | 2^21 | 2^21 | 2^23 | 65 Mbit |
| Plonky3 `uni-stark` (with ZK rows and randomizer) | 2^21.4 | 2^21.4 | 2^23.4 | 85 Mbit |
| spartan-whir (R1CS witness) | 2^21 | 2^21 | 2^23 | 65 Mbit |
| ProveKit (R1CS witness, BN254) | 2^22 | 2^22 | 2^24 | 1,066 Mbit |
| keccacheck (input bits, BN254) | 25,600 | 51,200 | 102,400 | 13 Mbit |
| Flock chain (GF(2^64)) | 2^14 | 2^14 | 2^16 | 1 Mbit |

The hypothesis holds only in part. Committing just the input states (keccacheck) cuts committed elements 41-fold against the AIR, but its 254-bit field leaves a five-fold cut in bits, and no sound implementation was available. The binary-field circuit (Flock) commits 62 times fewer bits than the AIR.

### N = 64

Single-threaded WASM in Node, prover time: `uni-stark` 2.0–2.1 s, Flock chain 3.5–3.6 s, `multi-stark` 4.7 s (rate 1/2) and 6.8 s (rate 1/4), keccacheck 6.2 s. All are within the 10 s target on one thread; `multi-stark` at rate 1/4 and keccacheck miss the 5 s stretch goal. spartan-whir was not run in WASM at N = 64: it needs about 8.7 GiB natively, past wasm32's 4 GiB. ProveKit takes 30 s natively on one thread and 10.5 GiB.

### Quantum Pools baselines

- **Wide AIR under FRI, 0.7–3 MB: reproduced.** `uni-stark` with hiding FRI at 128 proven bits gives 1.63 MB at rate 1/4 and 3.01 MB at rate 1/2 for N = 20.
- **Flock, 128 permutations in 0.40 s in a browser, 101 KB: time reproduced, size not at 128 bits.** 128 independent permutations take 0.32 s at rate 1/2 and 0.36 s at rate 1/8 in Chromium. At 128 proven bits the proofs are 271 KB and 123 KB.

### Recommendation

- **For 03: size the sweep for 2^21–2^23 KoalaBear elements per Keccak block.** That is the AIR and R1CS witness for 16 to 64 chained permutations, before the rest of the withdrawal is added. At that size a lower rate is costly in the browser: `multi-stark` at rate 1/4 takes 1.4 times as long as at rate 1/2 for a proof 20% smaller.
- **For 05: carry Keccak as an AIR in the multivariate prover, with one WHIR commitment.** `multi-stark` proves the full statement at 128 proven bits in 1.2 s at N = 20 and 4.7 s at N = 64 on one browser thread, in under 1 GB. Its gap is ZK. Plonky3 has HVZK WHIR ([Plonky3#1767](https://github.com/Plonky3/Plonky3/pull/1767)), but `multi-stark` does not use it at this revision; hiding WHIR is the roadmap's experiment 11. `uni-stark` shows that hiding this AIR costs little prover time. Under FRI it costs proof size, because every query opens all 2,637 columns; a narrow Keccak AIR is the roadmap's experiment 10.
- **R1CS with spartan-whir is the smaller-proof alternative, with limits.** It gives 110 KB at 100 bits, but takes twice the time and ten times the memory of `multi-stark`, cannot reach 128 bits at this revision, and its full ZK multiplies the proof eight-fold.
- **ProveKit is out.** In the browser it takes 39 s and a 47 MB download, and it proves over BN254's scalar field, which is no longer a candidate field ([charter decision 11](../../docs/charter.md#decisions)). Natively it proves N = 20 in 1.5 s.
- **A binary field is worth pursuing only through 07.** Flock commits 62 times fewer bits and proves the chain in 98 KB, but it has no ZK. Experiment 07 asks whether GF(2^192) arithmetic on lookup tables makes a binary-field verifier affordable on Monad, and whether a zero-knowledge binary-field PCS exists.
- **No GKR for Keccak can be built on yet.** keccacheck is not counted as sound and works over BN254's scalar field, and Plonky3's `gkr` crate cannot express Keccak.

## Security

**Profile 128** means at least 128 bits of proven IOP soundness, round by round, with 256-bit Keccak digests ([charter decision 10](../../docs/charter.md#decisions)). "Proven" includes BCHKS25 and DKT26 ([security](../../docs/security.md#proven)). Plonky3 counts with DKT26's line-MCA bound and, for FRI, BCHKS25's list-decoding agreement; spartan-whir and ProveKit use BCHKS25's proximity gap.

**Classical bits** are the interactive figures: round by round, grinding included, before the attacker's hash-query budget. `multi-stark` and Flock also add the digest's 2^−128 collision term to their union bound, which keeps them just under 128 (see [`multi-stark`](#plonky3-multi-stark-whir-not-zk)).

**The Fiat–Shamir figure** follows [security](../../docs/security.md#the-fiatshamir-figure). The BCS bound t·ε + t²/2^d, with its constants taken as 1, is read at success probability 1. Here ε is the IOP's round-by-round error without any collision term, since the bound carries its own. With 256-bit digests:
- a 128-bit IOP (`uni-stark`) gives 127.3 bits;
- an IOP of about 133 bits (`multi-stark` and Flock) gives 128.0, the digest's cap;
- at profile 100 the collision term is negligible, and the figure is 100.0.

With Chiesa–Yogev's constants, (t + k)·ε + 3.5t²/2^d, experiment 03 gets about 126.7 bits for a 128-bit IOP.

**Quantum bits** use experiment 03's reading of Chiesa–Manohar–Spooner Theorem 8.6(1), with its constants, 6(t²ε + 4t³/2^λ): quantum bits ≈ min{(κ − log₂6)/2, (λ − log₂24)/3}. That gives:
- **κ = 128:** 62.7 bits.
- **κ = 100:** 48.7 bits.
- **Digest cap:** 83.8 bits for a 256-bit digest, 81.1 for a 248-bit Poseidon2 digest.

With the constants taken as 1, as [security](../../docs/security.md#what-every-candidate-must-state) reads it, the same bound gives 64 bits at κ = 128 and 50 at κ = 100, capped at 85.3 by a 256-bit digest. The exact statements of both bounds are still "to verify" in [claims.md](../../docs/claims.md#security).

### Plonky3 `uni-stark`, hiding FRI (ZK)

- **Field.** KoalaBear (p = 2³¹ − 2²⁴ + 1). Challenges are in degree 8 (247 bits) at profile 128 and degree 4 (123 bits) at profile 100.
- **Domain.** Trace height 512 for N = 16 and 20, 2,048 for N = 64. The ZK randomisation doubles it, so the FRI domain is 2× height × blowup: 2^11 to 2^14.
- **Bound.** `p3_uni_stark::ProvenSecurity` (p3-security `fri.rs`, `deep.rs`, `proximity.rs`, `air.rs`) takes the better of two regimes:
  - **Unique decoding.** δ = (1 − ρ)/2.
  - **Johnson-regime list decoding.** Agreement α = √ρ·(1 + 1/2m), with the best multiplicity m searched for.

  Each regime is the minimum of DEEP-ALI, constraint composition (with the list size), the FRI commit phase and the query phase. The ethSTARK-conjecture presets (`FriParameters::new_benchmark*`) are not used. [`uni.rs`](provers/plonky3/src/uni.rs) binary-searches the fewest queries that reach the profile.
- **Profile 128, rate 1/2.** 225 queries and 16 bits of query grinding. The Johnson-regime query phase gives 225 × −log₂(0.707·(1 + 1/2m)) + 16 ≈ 128 bits. Unique decoding would give only 225 × −log₂(0.75) + 16 ≈ 109. The degree-8 field terms (DEEP and commit phase, ≈ 247 − log₂ of list size × domain × constraints) are far above 128. **Proven: 128.**
- **Profile 128, rate 1/4.** 113 queries: 113 × −log₂(0.5·(1 + 1/2m)) + 16 ≈ 128. **Proven: 128.**
- **Profile 100, degree 4.** The field binds. The Johnson regime reaches only 97 bits, because its terms divide list size × domain by the 123-bit field. Unique decoding with more queries reaches **100**.
- **Grinding.** 16 bits at each of the query, batching and out-of-domain sites.
- **Digest.** Keccak-256, salted leaves, 256-bit digests: 128-bit collision resistance.
- **Quantum.** 62.7 bits at profile 128 and 48.7 at profile 100, below the Keccak-256 cap of 83.8.
- **ZK.** `HidingFriPcs`:
  - The trace is extended to twice its height with random rows.
  - It carries as many random codewords as the extension degree, plus a randomizer polynomial.
  - Every Merkle leaf carries 5 KoalaBear elements of salt (155 bits).
  - Masks come from a CSPRNG (`StdRng`) seeded from the OS on every run.

  This is statistical honest-verifier ZK compiled with Fiat–Shamir. We take that from Plonky3's design; it was not re-proved here.
- **Assumptions.** Keccak-256 is modelled as a random oracle for Fiat–Shamir (`SerializingChallenger32` over Keccak-256) and for grinding.

### Plonky3 `multi-stark`, WHIR (not ZK)

- **Field.** KoalaBear, degree 8 at profile 128. At profile 100, degree 4 and degree 8 are both measured.
- **Domain.** The trace is stacked into one multilinear of 2^(log₂ height + ⌈log₂ 2,637⌉) entries: 2^21 for N = 16 and 20, 2^23 for N = 64. With a starting rate of 1/2 the first codeword has 2^22 to 2^24 entries.
- **Bound.** WHIR with `SecurityAssumption::JohnsonBound` (proven mutual correlated agreement up to the Johnson radius). Plonky3's own WHIR tests and examples use `CapacityBound`, which is disproven; it is replaced here.
  - **Per-term vs composite.** WHIR's `security_level` applies to each error term, not to their sum. So [`multi.rs`](provers/plonky3/src/multi.rs) raises the per-term target until `p3_multi_stark::security_report` reaches the profile. That report is the union bound over the zerocheck sumcheck, column batching, every WHIR round (OOD, sumcheck, proximity gaps, queries with PoW) and the 2^−128 Merkle collision term.
  - **Why 127.97 counts.** Profile 128 is about the IOP, and the IOP terms alone come to 133.7 bits at rate 1/2 and 132.9 at rate 1/4. The composite also carries the 2^−128 collision term, so with a 256-bit digest it can only approach 128 from below. A composite within 0.05 bits of the profile counts as meeting it. This composite is the interactive, round-by-round figure. The Fiat–Shamir figure, computed from the IOP terms alone, is 128.0.
- **Measured composites.**
  - Profile 128: 127.97 bits at rate 1/2 and 127.95 at rate 1/4, with 16 bits of PoW per round and per-term targets of 136 and 135.
  - Profile 100, degree 4: 100.19 bits. WHIR needs 24 bits of PoW per round to reach it in the 123-bit field, and that grinding shows in single-threaded WASM.
- **Quantum.** About 62.7 bits at 128 and 48.8 at 100.
- **ZK.** None. The zerocheck messages and WHIR openings are unmasked. Plonky3 merged HVZK WHIR ([Plonky3#1767](https://github.com/Plonky3/Plonky3/pull/1767)), but `multi-stark` at this revision does not use it.

### Flock (not ZK)

- **Field.** Witness bits are packed 64 per GF(2^64) element. Challenges are in GF(2^192).
- **Commitment.** WHIR over the additive binary Reed–Solomon code, opened through a bit ring switch. Upstream's `proven_list_decoding` profile applies (Johnson; the capacity regime is refused on binary domains). There is no out-of-domain sample at commit time, and Flock's own PoW is 0.
- **Union bound.** It has three kinds of term, composed as `multi-stark` composes its own:
  - the commitment's opening bound, which upstream composes from its own terms;
  - the PIOP terms;
  - the 2^−128 collision term of the 256-bit digest.
- **PIOP terms.** The zerocheck, lincheck and public-port terms come from the bounds in Flock's doc comments, each multiplied by the opening's list size, over |E| = 2^192. Each is at least 178 bits, so they barely move the union.
- **The commitment's target.** The collision term alone keeps the union under 128. So, by `multi-stark`'s rule, [`security.rs`](provers/flock/src/security.rs) raises the commitment's own target above the profile until the union is within 0.05 bits of it. A union of 127.95 leaves the other terms 2^−128·(2^0.05 − 1) ≈ 2^−132.8 between them, so the opening needs about 133 bits. Like `multi-stark`'s, the union is the interactive, round-by-round figure, before the attacker's hash-query budget. Its Fiat–Shamir figure, from the IOP terms alone, is 128.0.
  - **Profile 128.** The target is 133 bits (132 for the batch of 128 at rate 1/8). The opening bound is 132.9 to 133.5 bits, so the union is 127.95 to 127.96. Without the collision term, the IOP has 132.9 to 133.5 bits.
  - **Profile 100.** The collision term is negligible there, and the target stays at 100.
- **Queries at profile 128.**
  - **Rate 1/2.** For N ≤ 64, 275 queries plus 83 terminal queries, all with 16-bit PoW. For N = 128, 277 + 84 + 41, with 16- and 15-bit PoW.
  - **Rate 1/8.** For N ≤ 64, 83 queries with 16-bit PoW plus 49 terminal queries with 15-bit PoW. For N = 128, 83 + 49 + 31, with 16-, 15- and 13-bit PoW.
  - **Cost.** The collision term costs 3–4% more queries and proof bytes than a target of 128: 97.9 KB against 94.6 KB for the chain at N = 20, rate 1/8.
- **Method.** [`security.rs`](provers/flock/src/security.rs) re-derives the schedule exactly as `BitCommitment::new` does, checks it against the commitment Flock builds, and composes the terms by union bound.
- **Digest and assumptions.** Keccak-256 Merkle and Keccak-256 Fiat–Shamir.
- **Quantum.** About 62.7 bits at profile 128, as for `multi-stark`.
- **ZK.** None. Flock has no hiding commitment or masking.

### keccacheck (not ZK, not counted as sound)

- **Field.** BN254 Fr, used only as a prime field: no curve or pairing operation is in the inner proof.
- **Commitment.** circuit_whir WHIR, `ProvableList` (Johnson). Upstream's default of 100 bits is already in the proven regime; profile 128 raises only the security level.
- **Queries.**
  - Profile 100: 180 / 90 / 36 queries with 11-bit PoW, round-by-round minimum 101 bits.
  - Profile 128: 236 / 118 / 48 queries, minimum 129 bits.
- **Digest.** The Merkle digest is a single Poseidon2-BN254 element, so collision resistance is at most 127 bits. Profile 128 is therefore out of reach without changing the hash. Poseidon2 is also the Fiat–Shamir and PoW hash: an algebraic-hash random-oracle assumption.
- **Soundness issue.** As built at `ec20ea4`, an experiment kept outside this repository got upstream's unmodified verifier to accept a proof it should reject. **We therefore count no proven bits for it.** The report gives `proven_bits_if_fixed` (101 and 127) for comparison only. The details are not published here.
- **ZK.** None. GKR messages are unmasked, the WHIR commitment is the non-hiding variant, and every output state (every digest on the path) is a public input.

### spartan-whir (not ZK by default)

- **Field.** KoalaBear, quintic extension (155 bits). At profile 100, quartic needs 18 bits of folding grinding; at 128 it would need 42, beyond the 30-bit limit of Plonky3's grinding challenger.
- **Domain.** The witness is 2^21 entries at N = 16 and 20 and 2^23 at N = 64. At the compact schedule's starting rate of 1/4 the first codeword has 2^23 to 2^25 entries.
- **Schedule.** We used a compact WHIR schedule: rate 1/4, fold 6 then 4, first domain reduction 4. Upstream's recommended schedule gave a 575 KB proof at N = 16, against 110 KB.
- **Regime.** `SoundnessAssumption::JohnsonBound` for both the WHIR and Merkle components. **spartan-whir's default is `CapacityBound`, a disproven conjecture** (`src/security.rs:36-43`). The fork's p3-security uses the proximity-gap bound of BCHKS25 Theorem 1.5 (cited there as BCSS25). Its doc says the bound "requires mutual correlated agreement up to the Johnson bound"; upstream Plonky3 at `0d80373` cites that as proven (Hab25, BCGM26). That bound is looser than the one upstream now uses, so it errs on the safe side.
- **Profile 100: met.** The budget is split three ways (algebraic, WHIR, Merkle): WHIR component 102 bits, Merkle 104. 16 bits of query grinding, no folding grinding. First round: 93 queries.
- **Profile 128: out of reach.**
  - Upstream caps requests at `MAX_SECURITY_BITS = 123`, tied to the Poseidon2 digest.
  - The composed budget then reaches at most 119 bits.
  - The digest is 8 KoalaBear elements (about 248 bits, 124-bit collision resistance), which fails the 128 profile's 256-bit rule.
- **Assumptions.** Poseidon2 over KoalaBear as a random oracle for Merkle and Fiat–Shamir. That is an algebraic hash, beyond the generic assumptions; Keccak is not available at this revision.
- **Quantum.** 48.7 bits at profile 100. The 248-bit digest caps it at 81.1.
- **ZK.**
  - **Default:** none. The commitment is not hiding and the sumchecks are unmasked.
  - **`--zk`:** upstream's full-ZK path (hiding WHIR, masked sumchecks) works with our R1CS, but its proof is about 8× larger (`spartan-whir-zk-p100`). Its component bits were not derived here, so the report gives none.
- **Verifier.** The `DirectSparse` matrix closing makes the verifier re-evaluate the R1CS matrices (about 20M non-zero entries at N = 20). That is not succinct. An on-chain verifier would need upstream's SPARK mode, which was not measured.

### ProveKit (partial ZK)

- **Field.** BN254 Fr, as a prime field only: no curve or pairing in the proof.
- **Hash.** We set Keccak-256 for Merkle, proof of work and public-input hashing (ProveKit's default is Skyscraper), and checked the derived configuration for it.
- **WHIR settings.** Rate 1/4, folding 3, Johnson regime (BCHKS25, cited there as BCSS25) for both the witness and blinding commitments. ProveKit's capacity regime (STIR Conjecture 5.6) is not used.
- **Bound.**
  - **Profile 128.** ProveKit hard-codes 128 bits per round, made of analytic bits plus proof of work (10 bits per slot); the analytic minimum is 118.0 bits. The bound is per round, with no union bound over rounds, so a whole-proof figure would be a few bits lower.
  - **Profile 100.** ProveKit has no 100-bit setting. The wrapper rebuilds both configurations at 100 bits; rebuilding at 128 reproduces upstream's configuration exactly.
  - **Profile 128 is not claimed.** We report the per-round figure as ProveKit states it.
- **Digest.** Keccak-256: 128-bit collision resistance.
- **Quantum.** About 62.7 bits at 128.
- **ZK: partial.**
  - The witness commitment is hiding (WHIR ZK mode: masked codewords, privacy error 2^−251).
  - The Spartan sumcheck is masked by a committed blinding polynomial.
  - **But the claimed evaluations Az(r), Bz(r), Cz(r) and the lookup-challenge evaluations are sent in the clear.** Upstream itself calls this not full proof ZK, so we report `zk: false`.

## Not measured

- **No candidate result records.** Each approach here is one component of a candidate (its Keccak part), not a candidate, so no `*.result.json` is written and the repository's comparison table is unchanged. A record would not qualify anyway: the [qualification test](../../docs/metrics.md#result-records) needs a verifier measured on Monad, with its runtime size within 131,072 bytes, at least 20 proofs, and the mutation and non-canonical checks run with every case rejected.
- **No on-chain verifier**, by design. Proof bytes here are what a verifier would read, not what it would cost. Binary-field (Flock) and BN254 (keccacheck, ProveKit) proofs would cost very differently on Monad from KoalaBear ones; that is for 02 and 03.
- **No multi-threaded WASM**, although it is the primary browser figure under the target. Every browser figure here is the single-threaded fallback. At N = 20, 16 native threads prove 1.5 to 9.7 times faster than one, a rough guide to what Web Workers could recover.
- **No WASM SIMD**, which the target allows. One-off runs of Flock with `+simd128` showed no material change (`p3-binary-field` has no WASM SIMD path). Plonky3's KoalaBear has a WASM SIMD path that was not tried.
- **Grinding time is not reported separately.** It is inside prover time, and it matters in two places:
  - **Where the PoW is above 16 bits:** Plonky3 `multi-stark` at profile 100 with degree 4 (24 bits).
  - **In Flock's smaller configurations.** Proofs here are deterministic, so a configuration's grinding takes the same number of attempts in every run, and five runs do not average it out. A change of parameters draws a different number. When Flock was re-timed after its target changed, the chain at N = 20 moved by under 3%. Some configurations of tens to hundreds of milliseconds moved by up to three times, in either direction:
    - the batch at rate 1/2 and N = 64, on one thread, went from 49 to 157 ms;
    - the chain at rate 1/2 and N = 64, on one thread, went from 673 to 357 ms.

    On 16 threads each change shrinks about 16-fold, as a parallel proof-of-work search would.
- **Other configurations.**
  - KoalaBear's quintic extension (155 bits) at profile 128 was not tried; field choice belongs to 02.
  - Other Merkle arities, folding factors and rates beyond the two per approach were not tried; that sweep is 03.
- **Phones.** Only the M3 Max was used. Peak memory is reported for every run. Against the ≤4 GB laptop budget in the [charter](../../docs/charter.md): at N = 20 every prover stays under it except ProveKit's native prover, which reaches 3,822 MiB (4.0 GB) with 16 threads and 3,645 MiB on one. At N = 64 the two R1CS provers are well over: spartan-whir needs 8.7 GiB natively and ProveKit 10.5 GiB.
- **Wiring that an approach does not constrain is estimated, not built.** keccacheck's C2–C4 cost is an estimate (about +3–6 KB and +1–3% prover time, plus about −200 KB if padding lanes are no longer committed).
- **The Groth16 wrapper of keccacheck and ProveKit** is out of scope: no pairings in the proof path.

## Judgement calls

- **Prover time is witness plus proving, including proof serialization**, read from each prover's own clock. Setup that is fixed per N is excluded from the headline figure but recorded:
  - Plonky3: preprocessed commitment and key.
  - Flock: circuit construction.
  - ProveKit: key loading.
- **The two Flock layouts are both reported.** One is the full statement in one instance (`chain`). The other is upstream's batch of independent permutations (`batch`), the layout the Quantum Pools figure used. They answer different questions.
- **keccacheck was measured despite its soundness issue**, because it is the only Keccak GKR available. Its numbers show what the GKR route costs. Its soundness is reported as none.
- **Disclosure.** The keccacheck issue is described here only by its consequence. The demonstration is kept outside the repository.
- **Profile 128 is the IOP figure.** It means at least 128 bits of proven IOP soundness with 256-bit Keccak digests, and the Fiat–Shamir figure (127.3 to 128.0 bits) is shown alongside it. `multi-stark` and Flock also put the digest's 2^−128 collision term into their union bound, which keeps it just under 128. So a composite within 0.05 bits of the profile counts as meeting it; their IOP terms alone come to about 133 bits.
- **Plonky3's `gkr` crate** was not used, because it cannot express Keccak (see Method).

## Reproduce

```bash
./run.sh
```
