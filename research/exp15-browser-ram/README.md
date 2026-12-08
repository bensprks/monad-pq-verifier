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
| `scripts/` | Job generation (`configs.py`, `presets.py`), runners (`native.py`, `node-st.mjs`, `headless.sh`), wasm build (`build-web.sh`), and `summarize.py`, which writes the tables in `results/`. |
| `results/` | Raw runs and the fitted-model inputs: `prove.csv`/`prove.json` (one row per platform, job, prover, threads and streaming setting) and `grind.csv`. |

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

Every value is an exact field element and the randomness is drawn in the stock order, so the
proof is the stock prover's byte for byte. The tests check this for `HidingFriPcs` and LeanZK
over several shapes, FRI arities, cap heights, block sizes and keep levels; every benchmark
run also records the proof's Keccak-256 digest, and `summarize.py` checks that all runs of a
job agree across provers, platforms and streaming settings.

## Reproduce

Needs Rust 1.96.0 (`prover/rust-toolchain.toml`), Python 3.11+, and for the wasm build the
`wasm32-unknown-unknown` target, `rust-src`, and `wasm-bindgen-cli` 0.2.130.

```bash
(cd prover && cargo test --release)                 # byte-identical proofs, tamper rejection
(cd prover && cargo build --release)
scripts/build-web.sh                                # web/pkg-mt and web/pkg-st
```

One job, natively: `diff` proves an entry of `configs.json` with both provers and checks the
proofs are identical and verify (`run` proves with the one named in `"prover"`).

```bash
job=$(python3 -c 'import json; j = json.load(open("configs.json"))[0]; j["prover"] = "stream"; print(json.dumps(j))')
prover/target/release/exp15 diff "$job"
```

The result tables come from:

```bash
python3 -I scripts/native.py --exe prover/target/release/exp15 --jobs jobs.jsonl --out results/native-timing-X.jsonl --reps 3
python3 -I scripts/native.py --exe ./node-st --jobs jobs.jsonl --out results/node-st-X.jsonl --reps 3   # node-st: exec node scripts/node-st.mjs "$@"
python3 -I scripts/summarize.py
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
