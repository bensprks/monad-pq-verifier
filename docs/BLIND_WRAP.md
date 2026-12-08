# Blind Wrap: Privacy and Soundness of a Two-Layer Proof

**Status: draft, not externally reviewed.** The two theorems below are proven here and have not
been checked by anyone else. They need external cryptographic review before any canonical use
(AGENTS.md, invariant 3). Experiment 18 ([RESEARCH.md §12](RESEARCH.md)) uses them.

Every claim carries one label:

- **[lit]** proven in the cited literature. The reference list says what we read of each source.
- **[ours]** proven in this document, unreviewed.
- **[assumption]** an explicit assumption. We never count an assumption as proven.
- **[est]** a computed estimate from the stated formula and parameters.

## 0. Result in brief

The architecture:

1. The user's browser proves `π1 ← P1(x, w)` with a zero-knowledge STARK. This is `Π1`, the
   repository's `HidingFriPcs` uni-STARK with Keccak-256.
2. A relayer, or the user's own machine, receives `(x, π1)`. It proves
   `π2 ← P2((x), π1)` with a STARK that is not zero knowledge. `π2` shows that `V1(x, π1) = 1`.
   Optionally one `π2` covers `B` users, possibly through several aggregation layers.
3. Only `(x, π2)` goes to Monad, and only `V2` runs there. `π1` never goes on chain.

The results:

1. **Privacy [ours].** Everything the relayer does is a post-processing of `(x, π1)`. That covers
   an honest relayer and a malicious one that picks its Layer-2 randomness, grinding nonces or
   batch-mates adaptively, or publishes `π1`. Everything that reaches the chain is a
   post-processing too. So the on-chain proof is statistically zero knowledge, with the Layer-1
   error evaluated at the distinguisher's queries plus the relayer's: `ζ1(t + t_K)`.
   - No new random-oracle programming and no domain separation is needed.
   - At the parameters Experiment 18 studies, the bound is about `2^-72` against `2^64` classical
     queries, even if the relayer makes `2^40` hash calls [est].
   - The relayer learns `x`, `π1` and network metadata. Beyond `x` it learns nothing about `w`.
2. **Knowledge soundness [ours, under assumptions A1 and A2].** The error of the composition is at
   most `κ2(t) + κ1(t)`. With each of up to four layers at 102 bits (Johnson regime,
   `p3-security`), the composition keeps ≥100 bits classically. At the 128-bit profile
   `p3-security` caps every Keccak-256 layer at 128 bits, so four layers compose to about 126.
   - A1 is the assumption the direct path already makes: `Π1` with concrete Keccak is knowledge
     sound.
   - A2 is new. `Π2`'s Fiat–Shamir with Keccak must stay sound even though the relation it proves
     evaluates Keccak.
   - A2 is the heuristic every recursive STARK deployment rests on. The known attacks on it (§3.3)
     need an adversary-chosen circuit, a GKR-style protocol, or an accepting transcript prepared
     before the statement is bound. None of these applies to a fixed `V1` circuit inside a FRI
     STARK. §3.3 also gives a cheap hardening.
3. **Non-malleability [lit, abstract only; plus A1].** The relayer cannot redirect a withdrawal.
   Doing so needs simulation-extractability of `Π1`, and Chiesa–Fenzi prove BCS arguments
   UC-secure in the ROM without modification. Every field the user wants bound must be a public
   value of `x`.
4. **Quantum.**
   - **Soundness.** Each layer keeps the `~λ/2` QROM soundness that §5 of RESEARCH.md cites
     (CMS19). Knowledge extraction for BCS in the QROM is not established in any source we could
     read. The direct path has the same gap.
   - **Privacy improves.** `π1` is never verified on chain, so Layer 1 can move from 5-element
     (155-bit) to 9-element (279-bit) input-leaf salts without touching `src/`. In the studied
     `V1` circuits this costs 0 extra Keccak-f permutations [est].
   - With 9-element salts, the QROM salt bound of [LEANZK_HVZK.md §11.3](LEANZK_HVZK.md) becomes
     meaningful: about `2^-66` at `2^64` quantum queries [est, bound form only, constants not
     derived]. With 5-element salts it is vacuous.

## 1. Setting

**Oracle.** We use one random oracle `f: {0,1}* → {0,1}^256`, instantiated by padded Keccak-256, as
in [LEANZK_HVZK.md §11.4](LEANZK_HVZK.md).

- Zero knowledge is in the explicitly-programmable ROM (EPROM) [CY24, Def. 5.2.3]. A simulator
  outputs a list `µ` of query–answer pairs, and the distinguisher gets `f[µ]`.
- A query bound `t` counts oracle evaluations. For an attacker on concrete Keccak, read `t` as
  Keccak-256 evaluations.

**Layer 1.** `Π1 = (P1, V1)` is a non-interactive argument for the application relation `R1`. A
withdrawal is the example:

- `x = (root, nullifier, recipient, amount, fee, chain id, contract, expiry)`;
- `w = (note, secret key, Merkle path)`.

`Π1` is the `HidingFriPcs` uni-STARK, built with the BCS transformation [CY24, Ch. 25]. Its
masks and salts come from the operating system's CSPRNG and are used once.

**Layer 2.** `R2,B = {((x_1..x_B), (π1_1..π1_B)) : V1^K(x_i, π1_i) = 1 for all i}`.

- `K` is Keccak-256 as a fixed function, evaluated inside the Layer-2 circuit.
- `Π2 = (P2, V2)` is a non-ZK uni-STARK for `R2,B`, possibly a tree of `L` layers. We treat the
  whole tree as one argument whose extractor composes the per-layer extractors (§3.2).
- Every layer's transcript uses Keccak-256 with its own domain tag (§3.3).

**Relayer kernel.** A relayer is any oracle algorithm `Rel` with these properties:

- It may be randomized, adaptive and computationally unbounded.
- It makes at most `t_K` oracle queries.
- It receives `(x, π1, aux_K)`. `aux_K` must not depend on `w`. It holds, for example, other
  users' proofs, the relayer's keys, or its batching policy.
- Its output is anything: `π2`, a transaction, logs, a copy of `π1`.

## 2. Privacy

**Definition (adaptive ZK, EPROM) [CY24, Def. 5.2.3].** A non-interactive argument `(P, V)` has
adaptive zero-knowledge error `ζ(t)` if a simulator `S` exists with the following property. Take
any `t`-query adversary `A` that first chooses `(x, w) ∈ R` and a state `aux` with oracle access to
`f`, and then receives `π`. Its output in the two worlds below is `ζ(t)`-close in statistical
distance:

- the real world, where `π ← P^f(x, w)` and `A` keeps the oracle `f`;
- the simulated world, where `(π, µ) ← S^f(x)` and `A` continues with `f[µ]`.

**Theorem 1 (post-processing) [ours].** Suppose `Π1` has adaptive ZK error `ζ1(t)`. Take any
relayer kernel `Rel` making at most `t_K` queries, and define the composed prover
`P∘Rel(x, w) := Rel^f(x, P1^f(x, w), aux_K)`. Then `P∘Rel` has adaptive ZK error
`ζ1(t + t_K)`. Its simulator is:

```text
S_Rel^f(x): (π1, µ) ← S1^f(x);  out ← Rel^{f[µ]}(x, π1, aux_K);  return (out, µ)
```

`S_Rel` can evaluate `f[µ]` because it holds `µ` and has oracle access to `f`.

*Proof.* Fix a `t`-query admissible adversary `A` against `P∘Rel`. Build `A1` against `Π1`:

- `A1` runs `A`'s first stage unchanged and outputs the same `(x, w, aux)`.
- On receiving `π1` and continuing with oracle `g` (`g = f` in the real world, `f[µ]` in the
  simulated one), `A1` computes `out ← Rel^g(x, π1, aux_K)` and returns `A^g(aux, out)`.
  `aux_K` does not depend on `w`, and `A1` may hard-code it.

`A1` makes at most `t + t_K` queries. Its real world has the same distribution as `A`'s real world
against `P∘Rel`. Its simulated world has the same distribution as `A`'s simulated world against
`S_Rel`. The distance is therefore at most `ζ1(t + t_K)`. ∎

**Corollary 1 (batches) [ours].** Suppose a batch carries `B` users' proofs, each produced with
independent prover randomness.

- **For one user.** The other users' proofs are part of `aux_K`. An admissible adversary may
  choose their witnesses, and `A1` produces their proofs itself. The error is
  `ζ1(t + t_K + (B−1)·t_P)`, where `t_P` is one honest proof's oracle queries, grinding included.
- **For all `B` users jointly.** A hybrid over the users gives `B·ζ1(t + t_K + B·t_P)`, as in the
  `k`-fold observation of [CY24, §6.1].

**What Theorem 1 covers.**

- The relayer's choice of Layer-2 randomness, grinding nonces, batch composition and timing.
- A relayer that publishes `π1` or encodes bits of `π1` in `π2`. Both are functions of `π1`.
- Any Layer-2 proof system and any number of layers. No zero knowledge is needed from them.
- Random-oracle consistency across layers. The only programming is `S1`'s, at Layer-1 opened leaves
  ([LEANZK_HVZK.md §6](LEANZK_HVZK.md) describes it). Every later hash evaluation, including those
  inside the Layer-2 prover, is computed against `f[µ]`. So nothing is programmed twice and no
  domain separation is needed for privacy.

**What Theorem 1 does not cover.**

- The public statement `x`, which is public by design.
- Network metadata: the user's IP address, timing, which batch a proof joined, and how the fee is
  paid. Hiding these needs a separate channel (Tor, Oblivious HTTP, or a mixnet) or self-wrapping
  (§4).
- Prover randomness quality. With a seeded PRG instead of the OS CSPRNG, the guarantee becomes
  computational ([LEANZK_HVZK.md §11.1](LEANZK_HVZK.md)).
- Reuse of masks across proofs, which breaks the Layer-1 theorem itself
  ([LEANZK_HVZK.md §11.5](LEANZK_HVZK.md)).
- Browser side channels.

**Concrete error [est].**

- **Classical.** For `HidingFriPcs`, the salt term of the Layer-1 bound has the form
  `(q_A + E[q_P] + N_in)·N_in·p^-5` (§5 of RESEARCH.md and
  [LEANZK_HVZK.md §0](LEANZK_HVZK.md) give the form). Theorem 1 replaces `q_A` with `t + t_K`.
  - `N_in` counts the input-tree leaves: the trace, quotient and randomizer trees.
  - The trees have height `2^(13+1+b)` for the `register-file` Keccak AIR at log blowup `b` (the
    `+1` is the trace doubling of `HidingFriPcs`).
- **Quantum.** The QROM entry uses the form `q·sqrt(N_in·p^-s)` from
  [LEANZK_HVZK.md §11.3](LEANZK_HVZK.md), with `s` salt elements. Its constants are not derived.

The table takes `t = 2^64` adversary queries and `t_K = 2^40` relayer queries. `t_K = 2^40` is
far above the `~2^32` Keccak calls that Layer-2 proving and three 30-bit grinding sites take.

| Layer-1 log blowup `b` | `N_in` | Classical, one user | Classical, `B = 32` jointly | QROM form, 5-element salts | QROM form, 9-element salts |
|---:|---:|---:|---:|---:|---:|
| 1 | `2^16.6` | `2^-74.4` | `2^-69.4` | vacuous (`2^-5.2`) | `2^-67.2` |
| 2 | `2^17.6` | `2^-73.4` | `2^-68.4` | vacuous | `2^-66.7` |
| 3 | `2^18.6` | `2^-72.4` | `2^-67.4` | vacuous | `2^-66.2` |
| 4 | `2^19.6` | `2^-71.4` | `2^-66.4` | vacuous | `2^-65.7` |

**9-element salts in the Layer-2 circuit [est].**

- A `register-file` trace leaf grows from 451 to 455 field elements. That is 1,804 → 1,820 bytes,
  14 Keccak-f permutations either way.
- A quotient leaf grows from 50 to 54 elements, 2 permutations either way.
- A randomizer leaf grows from 15 to 19 elements, 1 permutation either way.
- So the `V1` circuit's Keccak-f count does not change at log blowup 1–6. This is computed with
  `research/exp18-blind-wrap/model/v1_model.py` on the research branch.
- `π1` grows by `16 B` per opened input leaf. `π1` never goes on chain.

## 3. Knowledge soundness

### 3.1 Facts and assumptions

**Definition [CY24, Def. 5.1.1].** Straight-line knowledge soundness in the ROM: an extractor reads
the adversary's output and its query trace, without rewinding.

- **F1 [lit].** BCS arguments built from a public-coin IOP are straight-line knowledge sound when
  the IOP has a straight-line state-restoration extractor. The error is
  `κ ≤ κ^sr_IOP(t) + κ^mm_MT(t) + t²/2^λ ≤ κ^sr_IOP(t) + 3.5·t²/2^λ`, with `λ = 256` for
  Keccak-256 [CY24, Thm. 26.1.1].
- **F2 [lit, abstract only].** FRI, batched FRI and Plonk-like protocols built on low-degree
  testing are round-by-round knowledge sound [BGKTTZ23]. Round-by-round knowledge soundness gives
  straight-line state-restoration knowledge soundness, `κ^sr ≤ (t + k)·κ^rbr` for `k` rounds
  [CY24, Thm. 31.3.1].
  `p3-security` computes the Johnson-regime per-round errors behind the repository's 100- and
  128-bit profiles.

**A1 (instantiated knowledge soundness of `Π1`) [assumption].** With Keccak-256 in place of `f`,
`Π1` is knowledge sound. For every adversary making `T` Keccak evaluations, its error equals the
ROM bound `κ1(T)` from F1–F2.

- The direct path, which verifies `π1` on chain, rests on the same assumption.
- A1 quantifies over every adversary. It therefore covers adversaries that obtain `π1` by running
  the Layer-2 extractor.

**A2 (Fiat–Shamir of `Π2` with a Keccak-evaluating relation) [assumption].** `Π2` compiled with
domain-separated Keccak-256 keeps the F1 error for `R2,B`, although `R2,B` evaluates Keccak.

- This cannot be proven in the ROM. Proving statements about the oracle uses it non-black-box. The
  arithmetized ROM of [CCGOS23] was introduced to give such recursion a model, with a construction
  that is not a plain FRI STARK.
- Read A2 as "the Layer-1 and Layer-2 oracles are independent although both are Keccak". §3.3
  discusses why we believe it at the fixed relation used here.

**A3 (Poseidon2 variant only) [assumption].** RESEARCH.md §12 also costs a variant whose Layer 2
and compression layer build their Merkle trees and transcripts with Poseidon2 over KoalaBear
(width 16). Only the final layer uses Keccak-256.

- Theorem 2 then needs a second oracle `g`, instantiated by Poseidon2. A3 asserts that Poseidon2
  meets F1's bound for those layers: collision resistance and Fiat–Shamir soundness at the layer's
  security level.
- A3 rests on algebraic cryptanalysis of a hash designed in 2023, not on Keccak. AGENTS.md
  invariant 2 excludes algebraic hashes. The variant is costed, not proposed.
- An assumption of A2's form is needed wherever a layer's relation evaluates a hash modelled as a
  random oracle. In this variant that includes the compression layer, whose relation and
  transcript both use Poseidon2.

### 3.2 Theorem

**Theorem 2 (composition) [ours, under A1 and A2].** Suppose `Π2` (all `L` layers) has
straight-line knowledge-soundness error `κ2(t)` for `R2,B` under A2, and `Π1` has error `κ1(t)`
under A1. Let `A` make at most `t` Keccak evaluations and output `(x⃗, π2)`. Then
`E := E1 ∘ E2` gives:

```text
Pr[ V2(x⃗, π2) = 1  ∧  ∃i: (x_i, E(x⃗, π2, tr)_i) ∉ R1 ]  ≤  κ2(t) + κ1(t + t_E2)
```

Here `t_E2` counts the Keccak evaluations `E2` adds, and `t_E2 = 0` for a straight-line `E2`
reading `A`'s query trace.

*Proof.* `E2` reads `A`'s trace and outputs `π1_1..π1_B`. By A2 and F1, except with probability
`κ2(t)`, every `V1^K(x_i, π1_i) = 1`. The algorithm "run `A`, then `E2`" is an adversary against
`Π1` that outputs `B` accepted proofs. Its Keccak evaluations are `A`'s. A1 gives a witness for
each, except with probability `κ1(t)`.

`κ1` needs no factor `B`. The round-by-round argument of [CY24, Thm. 31.3.1] charges each oracle
query to the one transcript it advances. Extending it to `B` simultaneous instances (our step, not
the book's) therefore costs nothing extra, and the same holds across the `L` layers. A union bound
gives the theorem. ∎

**Concrete bits [est].**

- Per query, the composition's success probability is at most `t·max_layer ε_layer` plus the
  collision term `3.5·t²/2^256`. Each layer at `λ` bits keeps the composition at about `λ` bits.
- Conservatively, we budget `log2(L + 1)` bits for the union over layers. Experiment 18's deepest
  design has four layers: Layer 1, Layer 2, a compression layer and the final layer. It therefore
  configures every layer at 102 bits, so the 100-bit target holds.
- At the 128-bit profile there is no room for margin. `p3-security` counts a Keccak-256
  digest-collision term that caps any layer at 128 bits, so four layers at 128 compose to about
  126 bits. RESEARCH.md §12 flags this shortfall.
- `t ≤ 2^64` keeps the collision term below `2^-125`.

**Quantum.**

- [lit, abstract only] CMS19 prove that SNARGs from round-by-round sound IOPs are secure in the
  QROM, with soundness about `λ/2` bits at `λ`-bit classical parameters. That is the `~50`/`~64`
  bits of §5.
- We found no proof of knowledge extraction for non-interactive BCS in the QROM. CMS19's abstract
  claims proof of knowledge for Micali only. [CDDGS25] treats interactive BCS in the standard
  model.
- Knowledge soundness matters here. For a withdrawal, an accepting `π1` *exists* whenever the
  nullifier belongs to anyone's note. Plain soundness of `Π2` would therefore not stop a
  redirect.
- The direct path has the same gap. The blind wrap claims "comparable to §5", not more.

### 3.3 Fiat–Shamir with a hash the relation evaluates (A2)

**Known attacks.**

- **KRS25** builds, for every Fiat–Shamir hash, a circuit whose GKR-based argument accepts a false
  statement. Equivalent circuits can be built for any circuit `C` and output `y`.
- **ePrint 2026/1838** extends this to instances generated from adversary-controlled programs.
  It covers "any protocol in which a cheating prover can prepare an accepting transcript before
  the statement is bound", including variants of Spartan and Aurora. Its mitigation is to derive
  the first challenge from the generated statement.

**Why A2 is plausible here.**

1. **The relation is fixed.** `R2,B` is the `V1` circuit, which the verifier contract hard-codes.
   No adversary chooses or generates it.
2. **The protocol is a FRI STARK, not GKR.** The full trace is committed before the first
   challenge. At the pinned Plonky3 rev, the uni-STARK transcript is seeded with the AIR's shape
   and binds the trace commitment and public values before drawing `α`
   (`uni-stark/src/prover.rs`, `constraint_phase`).
3. **Domain separation.** `V1`'s Keccak calls see Layer-1 framing: salted leaves, Layer-1
   transcript states. They never compute Layer-2 challenges.

**Hardening (requirement H3, §5).** Seed each layer's challenger with a domain tag, a digest of
that layer's AIR and configuration, and `x⃗`, before the first commitment. This is the 2026/1838
mitigation. On chain it costs one Keccak of a constant plus the statement.

Plonky3's seed carries the AIR shape but, as its own comment notes, not the constraint
polynomials. Absorbing the digest closes that gap.

### 3.4 Non-malleability against the relayer

The relayer holds an honest `π1` for `x`. To redirect funds it must produce an accepted `π2` for
some `x' ≠ x`, for example with another recipient or fee. That needs simulation-extractability of
`Π1`: an adversary that sees simulated proofs still cannot produce a new accepted proof without
a witness.

- [lit, abstract only] [CF24] prove that the BCS construction is UC-secure in the ROM without
  modification, which implies simulation-extractability.
- For concrete Keccak this is again an instantiation assumption, as A1 is.
- Replaying `π2` or `π1` for the same `x` changes nothing, because the nullifier is spent once.
- Copying `π2` from the mempool cannot change the recipient.

Requirement: every field the user wants bound must be a public value of `x`. That means the
recipient, amount, fee, optional relayer address, chain id, contract address and expiry.

## 4. The relayer

| | Relayer can | Relayer cannot |
|---|---|---|
| **Privacy** | Learn `x`, `π1`, and network metadata: IP, timing, batch-mates. Publish `π1`. | Learn anything about `w` beyond `x` (Theorem 1). Link a user's withdrawals except through metadata. |
| **Funds** | Censor, delay or drop a request. Choose the fee it accepts. | Redirect funds or change the amount or fee (§3.4). Spend a nullifier for another statement. Produce `π2` without an accepted `π1` (Theorem 2). |
| **Liveness** | Refuse service. | Stop the user from self-wrapping or using the direct path. |

**Fallbacks for a censored user.**

- **Self-wrap.** The user runs the relayer software on their own machine and submits
  `(x, π2)`. This keeps every guarantee and removes the relayer's metadata view. RESEARCH.md §12
  gives the measured or projected time.
- **Direct path.** The user submits `π1`, or a direct-path proof, to a `HidingFriPcs` verifier, as
  today. This costs Experiment 13's gas (§7 of RESEARCH.md).

## 5. Requirements for an implementation

| | Requirement | Why |
|---|---|---|
| H1 | Layer 1 is `HidingFriPcs` (or LeanZK after review), with fresh OS-CSPRNG masks and salts per proof. 9-element input-leaf salts are recommended. | Theorem 1; QROM privacy (§2) |
| H2 | `x` carries every field to bind: recipient, amount, fee, chain id, contract, expiry, optional relayer. | §3.4 |
| H3 | Every layer's challenger absorbs a domain tag, its AIR and configuration digest, and `x⃗` first. | A2, ePrint 2026/1838 |
| H4 | The Layer-2 circuit implements `V1` exactly, including the `< P` canonical checks, exact proof-length framing and PoW-witness ranges. | AGENTS.md invariant 4; Theorem 2 |
| H5 | Every layer has ≥`100 + log2(L + 1)` bits by `p3-security` in the Johnson regime (102 for four layers; 128, the cap, for the 128-bit profile), with PoW witnesses `< p`. | §3.2 |
| H6 | Keccak-256 everywhere, with no truncated digests. | AGENTS.md invariant 2 |
| H7 | The on-chain Layer-2 verifier keeps the `IPcsVerifier` / `IStarkVerifier` split, with a non-ZK PCS variant. | AGENTS.md invariant 5 |

## 6. Open questions for reviewers

1. **Theorem 1.** Is the EPROM post-processing argument complete for a relayer that runs Layer-2
   grinding against `f[µ]`? In particular, does the counting `t + t_K` suffice when `t_K` is
   random (expected versus worst-case queries)?
2. **A2.** Can A2 be replaced by a proof in the arithmetized ROM [CCGOS23] for FRI-based
   recursion? Can a concrete attack be built against a fixed STARK verifier circuit with domain
   separation?
3. **QROM extraction.** Is there a QROM knowledge-soundness result for non-interactive BCS? The
   direct path needs it too.
4. **Simulation-extractability.** Does [CF24]'s UC result for BCS hold for Plonky3's transcript
   order, where public values are bound after the trace commitment but before the first
   challenge?
5. **QROM salt bound.** Derive constants for `q·sqrt(N_in·p^-s)`, and decide between 9-element
   salts and crediting mask entropy ([LEANZK_HVZK.md §12](LEANZK_HVZK.md)).

## References

What we read of each source is noted. ePrint PDFs could not be downloaded from this environment
(HTTP 403), so for those we read only the abstract.

- **[CY24]** A. Chiesa, E. Yogev, *Building Cryptographic Proofs from Hash Functions*, 2024,
  <https://snargsbook.org>. Read in full: Defs. 5.1.1 and 5.2.3, Thms. 26.1.1 and 26.2.1, §6.1.
- **[CMS19]** A. Chiesa, P. Manohar, N. Spooner, *Succinct Arguments in the Quantum Random Oracle
  Model*, TCC 2019, ePrint 2019/834. Abstract only. Theorem 8.6 as cited in RESEARCH.md §5.
- **[BGKTTZ23]** A. Block, A. Garreta, J. Katz, J. Thaler, P. R. Tiwari, M. Zając, *Fiat–Shamir
  Security of FRI and Related SNARKs*, ASIACRYPT 2023, ePrint 2023/1071. Abstract only.
- **[KRS25]** D. Khovratovich, R. D. Rothblum, L. Soukhanov, *How to Prove False Statements:
  Practical Attacks on Fiat–Shamir*, CRYPTO 2025, ePrint 2025/118. Abstract only.
- **ePrint 2026/1838** G. Fenzi, *How to prove more false statements: Fiat–Shamir limitations
  on (generated) R1CS*. Abstract only.
- **[CCGOS23]** M. Chen, A. Chiesa, T. Gur, J. O'Connor, N. Spooner, *Proof-Carrying Data from
  Arithmetized Random Oracles*, EUROCRYPT 2023, ePrint 2023/587. Abstract only.
- **[CF24]** A. Chiesa, G. Fenzi, *zkSNARKs in the ROM with Unconditional UC-Security*, TCC 2024,
  ePrint 2024/724. Abstract only.
- **[CDDGS25]** A. Chiesa, M. Dall'Agnol, Z. Di, Z. Guan, N. Spooner, *Quantum Rewinding for
  IOP-Based Succinct Arguments*, TCC 2025, ePrint 2025/947. Abstract only.
- [LEANZK_HVZK.md](LEANZK_HVZK.md) (this repository, draft): simulator, salt term, QROM caveat.
