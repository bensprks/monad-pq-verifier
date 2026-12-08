# Experiment 15: browser prover memory and live grinding

Experiment 12's gas-cheapest picks needed 2.45–3.29 GiB of wasm32 memory, and their browser
times were projected from single-thread runs and an assumed grinding rate. This experiment:

1. adds a **streaming prover** for Plonky3's FRI PCS that never materialises a low-degree
   extension (LDE), and checks that its proofs are **byte-identical** to the stock prover's;
2. measures **grinding** live, in wasm32 with SIMD and Web Workers;
3. ships a **static benchmark page** that runs both provers and grinding on any device;
4. measures desktop numbers (native, V8 wasm, and headless browsers where available).

Measured and projected figures are labelled throughout. Nothing here supports a mobile claim
until the page has been run on named devices (see [Device benchmark](#device-benchmark)).

| Path | What it is |
|---|---|
| `prover/src/stream/` | The streaming PCS: `StreamMmcs` (salted Keccak-256 Merkle tree over an LDE it recomputes in blocks), `StreamFriPcs` (`TwoAdicFriPcs` replacement), `StreamHidingFriPcs` (`HidingFriPcs` replacement). Design notes in `stream/mod.rs`. |
| `prover/src/stark.rs`, `lean.rs` | Plonky3 uni-stark under `HidingFriPcs`, and Experiment 12's LeanZK layout, each with the stock or the streaming PCS. |
| `prover/src/run.rs`, `grind.rs`, `main.rs` | One benchmark job in, one JSON outcome out (time, phases, peak heap, peak RSS, proof digest); grinding trials. |
| `prover/src/web.rs` | The same entry points for the browser (`wasm-bindgen`, `wasm-bindgen-rayon`). |
| `prover/tests/differential.rs` | Stock vs streaming, byte for byte, plus tamper rejection. |
| `web/` | The benchmark page (`index.html`, `app.js`, `job-worker.js`), its jobs (`presets.json`), the built wasm (`pkg-mt/` threaded, `pkg-st/` single-thread), and a server that sets the required headers (`serve.py`). |
| `configs.json` | Experiment 12's 24 browser picks as jobs, each with real grinding (`pow`) and 1-bit grinding (`pow1`), with Experiment 12's measured and projected figures. |
| `scripts/` | Job generation (`configs.py`, `presets.py`), runners (`native.py`, `node-st.mjs`, `headless.sh`), wasm build (`build-web.sh`), `summarize.py` (raw runs to `results/prove.csv`, `grind.csv`) and `report.py` (`results/tables.md`). |
| `results/` | `tables.md` (every table), `prove.csv`/`prove.json` (one row per platform, job, prover, threads and streaming setting), `grind.csv`, `environment.json` (machine, images, browser versions), the job lists (`jobs/`), and the raw runs: `native-timing-*.jsonl`, `native-heap-A.jsonl`, `node-st-A.jsonl`, `browser/*.json`. |

## The streaming prover

The stock `TwoAdicFriPcs` keeps every committed matrix's LDE, its salts and all Merkle digest
layers until the proof is done, and its opening allocates an extension-field vector of LDE
height per opening point. At blowup `2^7` these are what fill a browser tab.

The streaming PCS keeps only coefficients. It recomputes the LDE in blocks of consecutive
bit-reversed leaves (each block is one coset DFT), hashes each block into its subtree as soon
as it is computed, regenerates salts from the ChaCha12 keystream position at the block's start,
and drops digest layers below `keep_level`. Openings recompute a leaf's group of
`2^keep_level` leaves. The batched FRI input is formed per opening point in coefficient space
and evaluated block by block; Plonky3's `prove_fri` then runs unchanged.

Each block goes to Plonky3's Merkle builder as one dense `[row | salts]` matrix, which it hashes
in place. The stock hiding MMCS passes the matrix and its salts side by side
(`HorizontalPair`), and the builder copies every such row into a fresh vector: millions of
allocations per commitment, which under threads in wasm queue on the allocator's lock. The FRI
round trees, built by Plonky3's own `prove_fri`, still take that path.

Every value is an exact field element and the randomness is drawn in the stock order, so the
proof is the stock prover's byte for byte. The tests check this for `HidingFriPcs` and LeanZK
over several shapes, FRI arities, cap heights, block sizes and keep levels; every benchmark
run also records the proof's Keccak-256 digest, and `summarize.py` checks that all runs of a
job agree across provers, platforms and streaming settings.

## Results

All figures are measured on one machine (see [Method notes](#method-notes)): 4 cores and 8 GB
of an AMD EPYC 4584PX. Every table is in [`results/tables.md`](results/tables.md), every row in
`results/prove.csv`. None of it is a phone measurement, and the 10 s target is for desktop
browsers.

**Proofs: identical.** All 597 runs succeeded; every run of a job produced the same proof bytes
on every platform, with either prover and any streaming setting, and every browser proof
matched the native one.

**Memory: 7–27× less.** Over Experiment 12's 24 browser picks with real grinding, the native
streaming prover peaks at 117–458 MiB of RSS against the stock prover's 2.12–3.94 GiB. In the
browsers, the six cheapest LeanZK picks reach 269–461 MiB of wasm memory against 2.43–3.24 GiB
for the stock prover (Experiment 12 measured 2.45–3.29 GiB); the six cheapest `HidingFriPcs`
picks reach 186–273 MiB. Through both commitments the streaming prover holds 36–65 MiB; the
FRI phase, where the batched FRI input (an extension-field vector of LDE height) is committed by
Plonky3's `prove_fri`, takes it to 245–434 MiB.

**Time: streaming is faster.** Recomputing an LDE block costs less than allocating and
rereading gigabytes. With 1-bit grinding (Experiment 12's measured setting) it is 38–41% faster
in Chromium, 31–35% in Firefox, 23–28% in WebKit, 3–13% natively, and 19–25% in V8 on one
thread.

**Browsers on 4 cores: grinding decides the 10 s target.** Streaming, with each pick's real
grinding:

| Experiment 12 picks | Chromium | Firefox | WebKit (proxy) | Native |
|---|---:|---:|---:|---:|
| Six cheapest LeanZK | 9.1–13.6 s, 1 of 6 ≤ 10 s | 10.0–14.9 s, 0 of 6 | 13.2–19.2 s, 0 of 6 | 4.8–6.5 s |
| Six cheapest `HidingFriPcs` | 7.8–16.3 s, 5 of 6 | 8.8–17.8 s, 2 of 6 | 10.9–23.5 s, 0 of 6 | 4.4–6.4 s |
| All 24 | 7.6–16.3 s, 16 of 24 | – | – | 4.1–6.5 s |

With 1-bit grinding the six cheapest LeanZK picks take 5.3–6.9 s in Chromium, 5.9–7.8 s in
Firefox and 7.5–9.2 s in WebKit. The rest is grinding: wasm32 Keccak-256 grinds at 12.0–18.0
MH/s on 4 browser threads against 73.1 MH/s natively, and a pick's expected 55–105 M grinding
hashes take 3.0–5.8 s in Chromium. Experiment 12 projected 9.1–12.3 s for these six picks on an
average device; the figures here are one desktop CPU's, not a device projection.

**Grinding rates.**

| Threads | Native | V8 (wasm32) | Chromium | Firefox | WebKit (proxy) |
|---:|---:|---:|---:|---:|---:|
| 1 | 18.4 MH/s | 5.0 MH/s | 4.7 MH/s | 4.4 MH/s | 3.1 MH/s |
| 4 | 73.1 MH/s | – | 18.0 MH/s | 16.4 MH/s | 12.0 MH/s |

Experiment 12 assumed 10.3 MH/s on one thread and 67.3 MH/s on eight, both from an Apple M3 Max
in Chromium (Experiment 03); on this CPU wasm reaches less than half the one-thread figure.
Natively, each pick's measured grinding (its real-grinding time minus its 1-bit time) is
0.8–1.7 s against 0.75–1.4 s expected from Experiment 12's hash counts at 73.1 MH/s: one random
draw per proof.

**Trade-off.** Keeping Merkle digests from level 6 or 9 up is best. Keeping leaf digests
(level 0) peaks at 543 MiB–1.43 GiB; level 12 saves nothing more. The default block is one
coset of the polynomial (2^14–2^15 leaves here): smaller blocks (2^11, 2^13) are 1.2–2.2× slower
and save at most 12%, larger ones (2^17, 2^19) are slower and use more memory.

## Reproduce

Needs Rust 1.96.0 (`prover/rust-toolchain.toml`), Python 3.11+, and for the wasm build the
`wasm32-unknown-unknown` target, `rust-src`, and `wasm-bindgen-cli` 0.2.130.

```bash
(cd prover && cargo test --release)                 # byte-identical proofs, tamper rejection
(cd prover && cargo build --release --no-default-features --features parallel)   # timed build
(cd prover && cargo build --release --target-dir target-heap)                    # heap-counting build
scripts/build-web.sh                                # web/pkg-mt and web/pkg-st
```

One job, natively: `diff` proves an entry of `configs.json` with both provers and checks the
proofs are identical and verify (`run` proves with the one named in `"prover"`).

```bash
job=$(python3 -c 'import json; j = json.load(open("configs.json"))[0]; j["prover"] = "stream"; print(json.dumps(j))')
prover/target/release/exp15 diff "$job"
```

The results come from the job lists in `results/jobs/`, run one job at a time on 4 otherwise
idle cores (native set B is the trade-off; `native-G1` runs with `RAYON_NUM_THREADS=1`, and
both grinding sets append to `native-timing-G.jsonl`):

```bash
python3 -I scripts/native.py --exe prover/target/release/exp15 --jobs results/jobs/native-A.jsonl --out results/native-timing-A.jsonl --reps 3
python3 -I scripts/native.py --exe ./node-st --jobs results/jobs/node-st-A.jsonl --out results/node-st-A.jsonl --reps 3   # node-st: exec node scripts/node-st.mjs "$@"
python3 -I scripts/native.py --exe prover/target-heap/release/exp15 --jobs results/jobs/native-heap-A.jsonl --out results/native-heap-A.jsonl
scripts/headless.sh chromium core 4 3 results/browser "headless Chromium, 4 cores"   # suites core, stock-vs-stream, baseline, all; firefox, webkit
python3 -I scripts/summarize.py
python3 -I scripts/report.py > results/tables.md
```

## Device benchmark

The page is static: serve `web/` with the two headers that enable WebAssembly threads
(`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`) from
a secure context (HTTPS, or `http://localhost` on the device itself). Without them the page
still runs, on one thread, and says so.

**On a Mac (or any desktop):**

```bash
cd research/exp15-browser-ram/web
python3 -I serve.py --reports ../results/devices
```

Open <http://localhost:8015/> in each browser to test.

**On a phone,** the page must be HTTPS or `localhost` on the phone itself:

- *Android, over USB:* enable USB debugging, then `adb reverse tcp:8015 tcp:8015` on the Mac and
  open `http://localhost:8015/` in Chrome on the phone.
- *iPhone or Android, over Wi-Fi with Tailscale:* `tailscale serve --bg 8015` on the Mac, and open
  the `https://<mac>.<tailnet>.ts.net/` address it prints on the phone (signed into the same tailnet).
- *iPhone or Android, over Wi-Fi with a local certificate:* `mkcert -install && mkcert <mac-ip>`,
  then `python3 -I serve.py --bind 0.0.0.0 --tls <mac-ip>.pem <mac-ip>-key.pem --reports ../results/devices`,
  and install mkcert's root CA on the phone (iOS: also enable it under Settings → General → About →
  Certificate Trust Settings). Open `https://<mac-ip>:8015/`.

`web/_headers` sets the same headers on static hosts that read that file.

**On each device:**

1. Fill in *Device and browser* (for example `iPhone 17, iOS 26.1, Safari`). Check the table under
   it says *Cross-origin isolated: yes* and *WebAssembly SIMD: yes*.
2. Run **Smoke test** (seconds). Every row should say *Same as native: yes*.
3. Run **Core** (grinding rate at 1 and all threads, and the six cheapest LeanZK picks with real
   grinding on the streaming prover), then **Stock vs streaming** (the same picks at 1-bit
   grinding, both provers). **Baseline** and **All** are longer.
4. Press **Send results to server** (saved under `results/devices/`), or **Download results**.

If a tab runs out of memory and reloads, the page records that job as a tab crash and offers
**Resume**. *Memory cap* lowers the largest wasm memory the page asks for, to see where a
tighter per-tab limit would stop a job. Afterwards, `python3 -I scripts/summarize.py` adds the device rows
to `results/prove.csv`.

URL parameters run a suite unattended: `?suite=core&threads=4&reps=3&auto=1&report=1`.

## Method notes

- **Machine.** AMD EPYC 4584PX (Zen 4, the CPU model of Experiment 12's runs), in a container
  limited to 4 CPUs (pinned to 4 cores) and 8 GB. The limits mimic a 4-core, 8 GB machine's
  core count and RAM, not its per-core speed, and not a phone browser's per-tab memory cap.
  One timed job at a time on those cores; each figure is the median of 3 runs (6 where
  Chromium ran a pick in two suites).
- **Builds.** Native: Rust 1.96.0, release, x86-64 baseline target features. Browser and V8:
  `wasm32-unknown-unknown` with `simd128`; the threaded build adds atomics and shared memory
  and runs `rayon` on Web Workers through `wasm-bindgen-rayon`. Timed builds leave out the heap
  counter (`peak-heap`), which slows allocation under threads; a separate untimed run with it
  records the heap by phase. Versions in `results/environment.json`.
- **Browsers.** Headless Chromium, Firefox and WebKit from the official Playwright image
  (`mcr.microsoft.com/playwright:v1.65.2-noble`), each opening the page from `localhost`
  (cross-origin isolated, threaded build, 4 threads). WebKit there is the WPE MiniBrowser on
  Linux: a desktop-Linux WebKit (JavaScriptCore) proxy, not an iOS Safari measurement. Firefox
  and WebKit report the host's core count in `navigator.hardwareConcurrency` (16 and 8), and
  Chromium's `navigator.deviceMemory` is the host's, not the container's; the page ran 4 workers
  on the 4 pinned cores in every browser (`poolThreads` in each result).
- **Memory.** Browsers and V8: the size the wasm instance's linear memory reached, which is
  what a browser charges the tab for (it never shrinks). Native: peak RSS.
- **Proof identity.** Every run records its proof's Keccak-256 digest. `summarize.py` flags any
  job (statement, parameters and seed) whose runs on any platform, with either prover and any
  streaming setting, produced different bytes; none did.
- **Grinding.** Jobs named `.../pow` grind at the pick's real bit counts, `.../pow1` at 1 bit
  (Experiment 12's measured setting). With a fixed seed a job's witnesses, and so its grinding
  work, are fixed: the `pow` times include one draw of that random work. The grinding rate is
  `Σ(witness + 1) / Σ time` over 24 fresh transcripts, the effective rate of Plonky3's
  smallest-witness search; the expected time of one `b`-bit grind is `2^b` over it.
- **Proxy AIR.** As in Experiment 12, proofs are of a proxy AIR with each design's shape. Its
  constraint evaluation allocates nothing per row, like a real AIR's: under threads in wasm
  every allocation takes the allocator's global lock. An earlier build that allocated per row
  (and counted every allocation in shared atomics) spent 1.4–6.4 s in the quotient phase on 4
  threads in Chromium, against under 0.7 s on one thread in V8; the timed builds take
  0.04–0.19 s on 4 threads in all three browsers.
