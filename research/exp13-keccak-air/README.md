# Experiment 13: narrow Keccak-f[1600] AIRs

Three real AIRs for 20 Keccak-f[1600] permutations over KoalaBear, at the repository's pinned
Plonky3 revision (`0d803737b681774186cd283b1fd2d8e493655c82`), proved under `HidingFriPcs`
(KoalaBear⁵, standard 32-byte Keccak-256 Merkle trees) and measured on `anvil --network monad`
with the repository's `HidingFriVerifier`. The write-up and recommendation are in
[`docs/RESEARCH.md` §7](https://github.com/bensprks/monad-pq-verifier/blob/main/docs/RESEARCH.md#7-experiment-13-real-narrow-keccak-airs-logup-vs-lookup-free).

## Result

The hypothesis was that dropping LogUp removes one input tree for ~20–30% less gas, ~15–20 KB
fewer bytes and ~30% less prover RAM and time. **It does not hold.**

- At identical FRI settings the lookup-free `register-file` matches the `logup-bus` on PCS
  gas: 0.98–1.02× over 180 settings, within 0.7% at the picks.
  - The LogUp tree costs ~1.0–1.35M gas (8–9%), and the register file's 70 extra columns
    cost the same back.
- `register-file` proofs are ~4% smaller (−7.8 KB at 100 bits, −12.4 KB at 128).
- Prover time is the same at log blowup 6–7, where the picks are. At lower blowups
  `register-file` is faster: at blowup 3, 12% in wasm32 and 22–25% natively with light
  grinding. Its peak memory is 0–3% higher.
- Cryptographically, the register file only drops a non-binding term (LogUp: 133.4 bits).
- `wide` (`p3-keccak-air`) needs 44.5–58M gas for the PCS opening alone, over Monad's 30M
  cap at every setting.
- The gas-cheapest narrow settings (log blowup 7) do not fit wasm32. Within the projected 10 s
  browser target: 14.2M gas at 100 bits and 18.9M at 128 (blowup 6, light grinding), at the
  edge (9.5 s projected; one `logup-bus` pick projected 10.7 s when re-timed).
- Recommendation: the `register-file` layout, for a simpler outer verifier (no LogUp path),
  not for gas. See [`docs/RESEARCH.md` §7](https://github.com/bensprks/monad-pq-verifier/blob/main/docs/RESEARCH.md#7-experiment-13-real-narrow-keccak-airs-logup-vs-lookup-free).

Measured: proofs, sizes, PCS gas, mutation rejection, native and wasm32 time and memory.
Projected: browser time and on-chain constraint-evaluation gas and code size. The full tables
from `report.py` follow.

### AIRs (20 permutations)

| Design | Main columns | Aux columns | Rows (used / committed) | Main cells | Degree | Constraints | Quotient chunks | Rotations | Trees | Bus | Checks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| `logup-bus` | 371 | 25 | 7,680 / 8,192 | 3.04M | 4 | 594 | 8 | 2 | 4 | 11 interactions/row, 7 fields | pass |
| `register-file` | 441 | 0 | 7,680 / 8,192 | 3.61M | 4 | 770 | 8 | 2 | 3 | none | pass |
| `wide` | 2633 | 0 | 480 / 512 | 1.35M | 3 | 3182 | 8 | 2 | 3 | none | pass |

### 100-bit, grinding g26

| Design | Pick | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | gas-cheapest | b7 a8 f3 q22 | 147.0 KB | 145.3 KB | 12.25M* | 10.59 s | does not fit wasm32 | – | 5.00 GiB |
| `logup-bus` | gas-cheapest within wasm32 | b6 a8 f3 q25 | 158.1 KB | 152.2 KB | 13.38M* | 5.84 s | 28.5 s | 14.4 s † | 2.51 GiB |
| `register-file` | gas-cheapest | b7 a8 f3 q22 | 139.1 KB | 137.4 KB | 12.33M* | 10.10 s | does not fit wasm32 | – | 5.14 GiB |
| `register-file` | gas-cheapest within wasm32 | b6 a8 f3 q25 | 150.9 KB | 145.9 KB | 13.41M* | 5.13 s | 26.3 s | 13.0 s † | 2.58 GiB |
| `wide` | gas-cheapest | b7 a8 f3 q22 | 397.5 KB | 395.2 KB | 44.51M ‡ | 3.21 s | 13.2 s | 8.3 s | 1.40 GiB |
| `wide` | smallest proof | b7 a8 f1 q22 | 397.3 KB | 397.5 KB | 44.77M ‡ | 3.59 s | 12.1 s | 7.9 s | 1.40 GiB |

Gas-cheapest per rate within wasm32 memory, 100-bit g26:

| Design | Log blowup | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | 3 | b3 a4 f3 q50 | 257.4 KB | 245.7 KB | 22.79M | 1.85 s | 6.3 s | 6.5 s | 0.33 GiB |
| `logup-bus` | 4 | b4 a8 f3 q38 | 206.0 KB | 199.2 KB | 18.31M | 2.58 s | 9.1 s | 7.5 s | 0.64 GiB |
| `logup-bus` | 5 | b5 a8 f3 q30 | 175.4 KB | 171.9 KB | 15.25M | 3.20 s | 14.8 s | 9.5 s | 1.27 GiB |
| `logup-bus` | 6 | b6 a8 f3 q25 | 158.1 KB | 152.2 KB | 13.38M* | 5.84 s | 28.5 s | 14.4 s † | 2.51 GiB |
| `register-file` | 3 | b3 a8 f3 q50 | 238.7 KB | 231.6 KB | 22.80M | 2.50 s | 5.5 s | 5.6 s | 0.33 GiB |
| `register-file` | 4 | b4 a8 f3 q38 | 196.9 KB | 193.5 KB | 18.33M | 3.57 s | 8.4 s | 6.6 s | 0.65 GiB |
| `register-file` | 5 | b5 a8 f3 q30 | 169.4 KB | 164.8 KB | 15.27M | 3.19 s | 14.3 s | 8.7 s | 1.29 GiB |
| `register-file` | 6 | b6 a8 f3 q25 | 150.9 KB | 145.9 KB | 13.41M* | 5.13 s | 26.3 s | 13.0 s † | 2.58 GiB |

### 100-bit, grinding g20

| Design | Pick | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | gas-cheapest | b7 a8 f3 q23 | 153.4 KB | 149.3 KB | 12.72M* | 8.28 s | does not fit wasm32 | – | 5.00 GiB |
| `logup-bus` | gas-cheapest within wasm32 | b6 a8 f3 q27 | 168.7 KB | 166.3 KB | 14.24M* | 4.40 s | 26.3 s | 9.5 s | 2.51 GiB |
| `register-file` | gas-cheapest | b7 a8 f3 q23 | 147.9 KB | 142.6 KB | 12.73M* | 8.29 s | does not fit wasm32 | – | 5.14 GiB |
| `register-file` | gas-cheapest within wasm32 | b6 a8 f3 q27 | 159.7 KB | 155.5 KB | 14.23M* | 4.26 s | 26.4 s | 9.5 s | 2.58 GiB |
| `wide` | gas-cheapest | b7 a8 f3 q23 | 411.8 KB | 406.8 KB | 45.82M ‡ | 1.85 s | 12.1 s | 4.4 s | 1.40 GiB |
| `wide` | smallest proof | b7 a8 f2 q23 | 411.7 KB | 407.2 KB | 45.89M ‡ | – | – | – | 1.40 GiB |

Gas-cheapest per rate within wasm32 memory, 100-bit g20:

| Design | Log blowup | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | 3 | b3 a8 f3 q54 | 263.0 KB | 257.8 KB | 24.43M | 1.13 s | 6.2 s | 2.4 s | 0.33 GiB |
| `logup-bus` | 4 | b4 a8 f3 q41 | 219.2 KB | 215.6 KB | 19.56M | 1.58 s | 9.0 s | 3.4 s | 0.64 GiB |
| `logup-bus` | 5 | b5 a8 f3 q33 | 190.6 KB | 185.1 KB | 16.48M | 2.49 s | 15.1 s | 5.6 s | 1.27 GiB |
| `logup-bus` | 6 | b6 a8 f3 q27 | 168.7 KB | 166.3 KB | 14.24M* | 4.40 s | 26.3 s | 9.5 s | 2.51 GiB |
| `register-file` | 3 | b3 a4 f3 q54 | 265.5 KB | 254.6 KB | 24.34M | 0.85 s | 5.5 s | 2.1 s | 0.33 GiB |
| `register-file` | 4 | b4 a8 f3 q41 | 210.7 KB | 205.0 KB | 19.51M | 1.34 s | 8.4 s | 3.1 s | 0.65 GiB |
| `register-file` | 5 | b5 a8 f3 q33 | 183.4 KB | 180.1 KB | 16.56M | 2.29 s | 14.3 s | 5.2 s | 1.29 GiB |
| `register-file` | 6 | b6 a8 f3 q27 | 159.7 KB | 155.5 KB | 14.23M* | 4.26 s | 26.4 s | 9.5 s | 2.58 GiB |

### 128-bit, grinding g26

| Design | Pick | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | gas-cheapest | b7 a8 f3 q30 | 189.2 KB | 187.5 KB | 15.76M* | 9.83 s | does not fit wasm32 | – | 5.00 GiB |
| `logup-bus` | gas-cheapest within wasm32 | b6 a8 f3 q35 | 207.7 KB | 200.1 KB | 17.66M* | 5.20 s | 26.2 s | 13.6 s † | 2.51 GiB |
| `register-file` | gas-cheapest | b7 a8 f3 q30 | 176.8 KB | 178.4 KB | 15.73M* | 8.82 s | does not fit wasm32 | – | 5.14 GiB |
| `register-file` | gas-cheapest within wasm32 | b6 a8 f3 q35 | 197.7 KB | 191.5 KB | 17.61M* | 5.51 s | 26.5 s | 13.1 s † | 2.58 GiB |
| `wide` | gas-cheapest | b7 a8 f3 q30 | 502.5 KB | 498.7 KB | 55.35M ‡ | 2.44 s | 12.1 s | 7.9 s | 1.40 GiB |
| `wide` | smallest proof | b7 a8 f2 q30 | 501.3 KB | 498.1 KB | 55.40M ‡ | 2.62 s | 12.1 s | 7.9 s | 1.40 GiB |

Gas-cheapest per rate within wasm32 memory, 128-bit g26:

| Design | Log blowup | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | 4 | b4 a8 f3 q52 | 266.0 KB | 261.0 KB | 24.00M | 2.83 s | 9.1 s | 7.4 s | 0.64 GiB |
| `logup-bus` | 5 | b5 a8 f3 q42 | 232.9 KB | 229.5 KB | 20.25M | 3.94 s | 14.7 s | 9.5 s | 1.27 GiB |
| `logup-bus` | 6 | b6 a8 f3 q35 | 207.7 KB | 200.1 KB | 17.66M* | 5.20 s | 26.2 s | 13.6 s † | 2.51 GiB |
| `register-file` | 4 | b4 a8 f3 q52 | 257.6 KB | 249.7 KB | 23.96M | 2.31 s | 8.4 s | 6.6 s | 0.65 GiB |
| `register-file` | 5 | b5 a8 f3 q42 | 225.1 KB | 218.3 KB | 20.17M | 3.14 s | 14.4 s | 8.8 s | 1.29 GiB |
| `register-file` | 6 | b6 a8 f3 q35 | 197.7 KB | 191.5 KB | 17.61M* | 5.51 s | 26.5 s | 13.1 s † | 2.58 GiB |

### 128-bit, grinding g20

| Design | Pick | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | gas-cheapest | b7 a8 f3 q33 | 207.6 KB | 201.6 KB | 17.03M* | 8.29 s | does not fit wasm32 | – | 5.00 GiB |
| `logup-bus` | gas-cheapest within wasm32 | b6 a8 f3 q38 | 223.9 KB | 214.3 KB | 18.93M* | 4.37 s | 26.3 s | 9.5 s | 2.51 GiB |
| `register-file` | gas-cheapest | b7 a8 f3 q33 | 197.5 KB | 191.3 KB | 17.02M* | 8.30 s | does not fit wasm32 | – | 5.14 GiB |
| `register-file` | gas-cheapest within wasm32 | b6 a8 f3 q38 | 212.3 KB | 207.8 KB | 18.85M* | 4.25 s | 26.3 s | 9.5 s | 2.58 GiB |
| `wide` | gas-cheapest | b7 a8 f3 q32 | 527.5 KB | 522.4 KB | 58.03M ‡ | 1.83 s | 12.1 s | 4.4 s | 1.40 GiB |
| `wide` | smallest proof | b7 a8 f2 q32 | 525.6 KB | 522.1 KB | 58.09M ‡ | – | – | – | 1.40 GiB |

Gas-cheapest per rate within wasm32 memory, 128-bit g20:

| Design | Log blowup | FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | 4 | b4 a8 f3 q56 | 285.5 KB | 275.9 KB | 25.56M | 1.59 s | 9.0 s | 3.4 s | 0.64 GiB |
| `logup-bus` | 5 | b5 a8 f3 q45 | 250.8 KB | 240.8 KB | 21.50M | 2.52 s | 14.8 s | 5.4 s | 1.27 GiB |
| `logup-bus` | 6 | b6 a8 f3 q38 | 223.9 KB | 214.3 KB | 18.93M* | 4.37 s | 26.3 s | 9.5 s | 2.51 GiB |
| `register-file` | 4 | b4 a8 f3 q56 | 276.4 KB | 267.7 KB | 25.60M | 1.33 s | 8.4 s | 3.1 s | 0.65 GiB |
| `register-file` | 5 | b5 a8 f3 q45 | 236.7 KB | 229.2 KB | 21.40M | 2.26 s | 14.3 s | 5.2 s | 1.29 GiB |
| `register-file` | 6 | b6 a8 f3 q38 | 212.3 KB | 207.8 KB | 18.85M* | 4.25 s | 26.3 s | 9.5 s | 2.58 GiB |

### Gas-cheapest setting projected within the 10 s desktop browser target

| Design | Profile | Grinding | FRI | STARK proof | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---|---|---|---:|---:|---:|---:|---:|---:|
| `logup-bus` | 100 | g20 | b6 a8 f3 q27 | 168.7 KB | 14.24M* | 4.40 s | 26.3 s | 9.5 s | 2.51 GiB |
| `logup-bus` | 128 | g20 | b6 a8 f3 q38 | 223.9 KB | 18.93M* | 4.37 s | 26.3 s | 9.5 s | 2.51 GiB |
| `register-file` | 100 | g20 | b6 a8 f3 q27 | 159.7 KB | 14.23M* | 4.26 s | 26.4 s | 9.5 s | 2.58 GiB |
| `register-file` | 128 | g20 | b6 a8 f3 q38 | 212.3 KB | 18.85M* | 4.25 s | 26.3 s | 9.5 s | 2.58 GiB |

### Register file ÷ LogUp bus prover cost at identical FRI settings (timed)

| Metric | Settings | Median | Min | Max |
|---|---:|---:|---:|---:|
| native 4-core time (real grinding) | 20 | 0.908 | 0.752 | 1.381 |
| wasm32 1-thread time | 16 | 0.933 | 0.877 | 1.009 |
| peak memory | 16 | 1.017 | 0.997 | 1.025 |

By log blowup (register file ÷ bus, medians of 3; `g26` native times include random grinding):

| Log blowup | wasm32 1-thread | Native 4-core, `g20` | Native 4-core, `g26` | Peak memory |
|---:|---:|---:|---:|---:|
| 3 | 0.88–0.89 | 0.75–0.78 | 0.77–0.98 | 1.00 |
| 4 | 0.93 | 0.84–0.85 | 0.82–1.38 | 1.01 |
| 5 | 0.95–0.98 | 0.90–0.92 | 0.80–1.00 | 1.02 |
| 6 | 0.92–1.01 | 0.97 | 0.88–1.06 | 1.03 |
| 7 | – | 1.00 | 0.90–0.95 | – |

### Log-blowup-6 picks timed again, after every other step

First: the median of 3 above. Again: median of the re-runs (each listed), under the same lock.

| Design | FRI | Native 4-core: first / again | wasm32 1-thread: first / again (each) | Browser projected: first / again |
|---|---|---:|---:|---:|
| `logup-bus` | b6 a8 f3 q27 | 4.40 / 4.37 s | 26.3 / 29.5 s (29.5, 29.5, 26.2) | 9.5 / 10.7 † s |
| `register-file` | b6 a8 f3 q27 | 4.26 / 4.25 s | 26.4 / 26.4 s (26.5, 26.4, 26.2) | 9.5 / 9.5 s |
| `logup-bus` | b6 a8 f3 q38 | 4.37 / 4.38 s | 26.3 / 26.3 s (26.5, 26.3, 26.2) | 9.5 / 9.5 s |
| `register-file` | b6 a8 f3 q38 | 4.25 / 4.29 s | 26.3 / 26.3 s (26.3, 26.3, 26.2) | 9.5 / 9.5 s |
| `logup-bus` | b6 a8 f3 q25 | 5.84 / 5.08 s | 28.5 / 26.2 s (26.2) | 14.4 † / 13.6 † s |
| `register-file` | b6 a8 f3 q25 | 5.13 / 5.42 s | 26.3 / 26.2 s (26.2) | 13.0 † / 13.0 † s |
| `logup-bus` | b6 a8 f3 q35 | 5.20 / 5.36 s | 26.2 / 26.6 s (26.6) | 13.6 † / 13.7 † s |
| `register-file` | b6 a8 f3 q35 | 5.51 / 4.46 s | 26.5 / 26.5 s (26.5) | 13.1 † / 13.1 † s |

### Register file ÷ LogUp bus at identical FRI settings (180 grid points)

| Metric | Median | Min | Max |
|---|---:|---:|---:|
| pcs_charged_gas | 1.000 | 0.983 | 1.018 |
| calldata_bytes | 0.962 | 0.930 | 1.011 |
| stark_flat_bytes | 0.964 | 0.915 | 1.010 |
| peak_rss_bytes | 1.019 | 0.986 | 1.027 |

\* Maximum over 5 independent openings (`results/verify.jsonl`); otherwise one opening (seed 7). ‡ Over Monad's 30M per-transaction gas cap, measured without the cap.

### Picks re-proved with real grinding

| Pick | STARK verified | PCS gas, 5 openings (max) | Spread | Calldata mutations rejected |
|---|---|---:|---:|---:|
| `logup-bus/100/g20/cheapest_gas` | True | 12.72M | 41,811 | 32/32 |
| `logup-bus/100/g20/cheapest_gas_wasm32` | True | 14.24M | 79,844 | 32/32 |
| `logup-bus/100/g26/cheapest_gas` | True | 12.25M | 86,108 | 32/32 |
| `logup-bus/100/g26/cheapest_gas_wasm32` | True | 13.38M | 93,768 | 32/32 |
| `logup-bus/128/g20/cheapest_gas` | True | 17.03M | 150,164 | 32/32 |
| `logup-bus/128/g20/cheapest_gas_wasm32` | True | 18.93M | 155,584 | 32/32 |
| `logup-bus/128/g26/cheapest_gas` | True | 15.76M | 115,706 | 32/32 |
| `logup-bus/128/g26/cheapest_gas_wasm32` | True | 17.66M | 202,212 | 32/32 |
| `register-file/100/g20/cheapest_gas` | True | 12.73M | 52,137 | 32/32 |
| `register-file/100/g20/cheapest_gas_wasm32` | True | 14.23M | 52,457 | 32/32 |
| `register-file/100/g26/cheapest_gas` | True | 12.33M | 54,058 | 32/32 |
| `register-file/100/g26/cheapest_gas_wasm32` | True | 13.41M | 68,908 | 32/32 |
| `register-file/128/g20/cheapest_gas` | True | 17.02M | 119,163 | 32/32 |
| `register-file/128/g20/cheapest_gas_wasm32` | True | 18.85M | 147,240 | 32/32 |
| `register-file/128/g26/cheapest_gas` | True | 15.73M | 94,518 | 32/32 |
| `register-file/128/g26/cheapest_gas_wasm32` | True | 17.61M | 108,482 | 32/32 |
| `wide/100/g20/cheapest_gas` | True | over 30M cap | – | – |
| `wide/100/g20/smallest_proof` | True | over 30M cap | – | – |
| `wide/100/g26/cheapest_gas` | True | over 30M cap | – | – |
| `wide/100/g26/smallest_proof` | True | over 30M cap | – | – |
| `wide/128/g20/cheapest_gas` | True | over 30M cap | – | – |
| `wide/128/g20/smallest_proof` | True | over 30M cap | – | – |
| `wide/128/g26/cheapest_gas` | True | over 30M cap | – | – |
| `wide/128/g26/smallest_proof` | True | over 30M cap | – | – |

### Where the LogUp tree's cost goes (at `logup-bus`'s g26 gas-cheapest setting, max of 3 openings)

| Profile | Layout | Committed matrices (width, points) | PCS calldata | PCS gas |
|---|---|---|---:|---:|
| 100 | bus | `[[5, 1], [371, 2], [25, 2], [75, 1]]` | 145.0 KB | 12.25M |
| 100 | bus-without-lookup-tree | `[[5, 1], [371, 2], [75, 1]]` | 130.2 KB | 11.24M |
| 100 | register-file | `[[5, 1], [441, 2], [75, 1]]` | 139.6 KB | 12.33M |
| 128 | bus | `[[5, 1], [371, 2], [25, 2], [75, 1]]` | 188.8 KB | 15.76M |
| 128 | bus-without-lookup-tree | `[[5, 1], [371, 2], [75, 1]]` | 168.9 KB | 14.41M |
| 128 | register-file | `[[5, 1], [441, 2], [75, 1]]` | 179.6 KB | 15.72M |

### LeanZK reference (shape proxy, g26, at each design's HidingFriPcs gas-cheapest FRI setting)

| Design | Profile | Rows committed | Queries | Quotient chunks | PCS calldata | PCS gas | vs HidingFriPcs |
|---|---|---:|---:|---:|---:|---:|---:|
| `logup-bus` | 100 | 8,192 | 22 | 4 | 118.9 KB | 10.57M | -14% |
| `logup-bus` | 128 | 8,192 | 30 | 4 | 151.6 KB | 13.46M | -14% |
| `register-file` | 100 | 8,192 | 22 | 4 | 113.7 KB | 10.69M | -13% |
| `register-file` | 128 | 8,192 | 30 | 4 | 147.2 KB | 13.62M | -13% |
| `wide` | 100 | 1,024 | 22 | 3 | 379.8 KB | 43.15M | -3% |
| `wide` | 128 | 1,024 | 30 | 3 | 474.4 KB | 53.44M | -3% |

### On-chain constraint evaluation (projection)

| Design | EF5 ops (mul / const mul / add) | Gas | Straight-line code | Table + interpreter |
|---|---:|---:|---:|---:|
| `logup-bus` | 3,035 / 2,298 / 7,470 | 3.89M–6.99M | 213 KiB | 90 KiB |
| `register-file` | 3,544 / 2,139 / 7,661 | 4.29M–7.52M | 222 KiB | 93 KiB |
| `wide` | 11,924 / 0 / 27,045 | 13.34M–22.77M | 647 KiB | 268 KiB |

## Designs

| Design | Arithmetization |
|---|---|
| `logup-bus` | Narrow, 16 rows per round. Lanes move between rows as 3-limb messages on one LogUp bus (`p3-lookup`, proved with `p3-batch-stark`): one more committed tree. |
| `register-file` | The same rows, columns and bitwise constraints, lookup-free: the 25 lanes and 5 column parities ride along every row in a 90-column register file; each row type reads and writes fixed slots and copies the rest. |
| `wide` | Upstream `p3-keccak-air`: one row per round, 2,633 columns. |

The narrow schedule (period 16, row type from a periodic one-hot selector):

| Row | Type | Work area (5 × 64 bits) |
|---|---|---|
| 2x | column x, part A | A'[x][0], A'[x][1], A'[x][2], C[x], C'[x] |
| 2x+1 | column x, part B | A'[x][3], A'[x][4], C[x−1], C[x+1] |
| 10+Y | plane Y | B[0][Y] … B[4][Y] |
| 15 | idle | register file: permute slots back to lane order |

Column rows check theta as `p3-keccak-air` does, with part A reading part B as the next row.
Plane rows check chi and iota. Rho and pi are wiring between the column rows' outputs and the
plane rows' inputs. Lanes are packed as limbs of 22, 21 and 21 bits, each a recomposition of
boolean columns, so every packed value is canonical. Every constraint has degree ≤ 4 (a
periodic selector counts as degree 1), which `HidingFriPcs` turns into 8 quotient chunks;
`p3-keccak-air` has degree 3, also 8 chunks. All three read only the current and next row
(2 rotations).

Not built:

- **Two-row fold of `p3-keccak-air`** (each round's row split over two rows, 1,280 columns,
  2¹⁰ rows). It keeps `p3-keccak-air`'s ~3,200 constraints, so its on-chain constraint
  evaluation would cost about what `wide`'s does (below).
- **Byte-table LogUp** (8-bit XOR/AND lookups, as zkVM Keccak chips use). It would add a 2¹⁶-row
  preprocessed table (taller than the 2¹³-row trace, so the table sets the height), ~1,000
  lookups per round and their aux columns to a bus that already does not beat the register file.

## Checks

`exp13 check` (results in `results/check.jsonl`), for every design at 20 permutations:

- every committed input and output equals the reference permutation, `tiny-keccak`, and the
  Keccak team's known answers for f(0) and f(f(0));
- every constraint holds (and the LogUp bus balances);
- single-cell mutations are rejected: boolean cells flipped (so only the gated constraints can
  catch them), other cells +1, across theta, parity, C', chi, iota, round flags, registers or
  payloads, round id;
- a spliced permutation (round 12 recomputed from a state with one flipped bit) is rejected;
  for `logup-bus` every row constraint still holds and only the bus catches it.

## Method

- **Queries** come from `p3-security`'s proven report (unique decoding and Johnson-regime list
  decoding, no conjectured bounds), solved per design, profile (100 and 128 bits), grinding
  preset, log blowup 3–7, max fold arity 2/4/8 and final polynomial length 2–8. Grinding
  presets: `g26` (query 26, OOD/batch/lookup 24, fold 20 bits; Experiment 12's) and `g20`
  (20, 20, 16). The LogUp fingerprint term `ε ≤ N(W+2)/|EF|` (11 interactions per row, 7-field
  messages, 2¹³ rows) is 133.4 bits before grinding and never binds.
- **Sizes**: one real STARK proof per design and FRI setting (180 each, 540 in all), without
  grinding: the layout and the byte count are those of the ground proof (a PoW witness is
  4 bytes either way). Every pick is proved again with real grinding (`results/verify.jsonl`).
- **Gas**: the repository's exporter builds a `HidingFriPcs` opening with each design's committed
  layout (randomizer, main, LogUp permutation trace, and the quotient chunks merged into one
  matrix, as Experiment 12 did) at the same FRI setting with real grinding, and
  `HidingFriVerifier` (`main` at `00809fb`, 21,927 B) verifies it on `anvil --network monad`;
  `charged_gas_max` is the Monad charge. Settings whose opening is rejected under Monad's 30M
  per-transaction gas cap are measured again on an `anvil` without the cap (‡: unusable on
  Monad). Picks are re-measured over 5 independent openings, with 32 random calldata mutations
  of the first.
- **Picks** per design, profile and grinding preset: the gas-cheapest setting within the gas
  cap, the smallest proof, and the gas-cheapest setting whose prover fits wasm32 memory
  (native peak memory, which matched wasm32 linear memory within 1% in Experiment 12, under
  4 GiB less Experiment 12's 4.5% margin), also at each log blowup.
- **Constraint evaluation on chain** (projection; `IStarkVerifier` does not exist yet):
  `exp13 shape` counts the KoalaBear⁵ operations of each AIR's constraint DAG at the
  out-of-domain point (structural common subexpressions shared) plus folding by powers of
  alpha and, for the bus, the LogUp side; `onchain/EF5OpGas.t.sol` measures gas per operation
  against `src/fields/KoalaBear5.sol`.
- **Prover time and memory** (`timing.py`): on the benchmark host, one proof at a time under
  the host's shared timing lock, in a container limited to 4 CPUs and 8 GiB with affinity to
  4 dedicated cores (set with `taskset` inside the container: rootless podman has no cpuset
  controller). These limits mimic a 4-core, 8 GiB machine's core count and memory, not its
  per-core speed and not a phone's per-tab limits. Native: 4 threads, real grinding. wasm32:
  the `wasm32-wasip1` build with `+simd128` (Plonky3's batched Keccak-256 has a simd128 kernel;
  KoalaBear arithmetic has none at this revision) under Node 22's V8, one thread, no grinding.
  Medians of 3 runs. Settings over 4 GiB were run as wasm32 once per design, to confirm they fail.
  Every log-blowup-6 pick (the settings near the 10 s target and Experiment 12's 15 s cap) was
  timed again, under the same lock, after all other steps had finished
  (`results/timing_rerun.jsonl`, with start and end times and the host's load average).
  Build-slot work on cores 0–7 (builds, `anvil` gas runs, this experiment's sweep workers,
  other experiments' untimed jobs) was allowed during timing. Those cores are on the other
  CCD, with their own L3, so they share only DRAM and Infinity Fabric bandwidth with the
  timing cores. The 9 timed runs known to overlap one such job are within 0.6% of their
  repetitions.
  The browser figure is a **projection**, made as Experiment 12 made it: wasm32 time plus
  grinding at Experiment 03's measured 1-thread Chromium Keccak rate (10.3 MH/s), divided by
  2.8 (Experiment 03's worst measured multi-thread speedup). † marks configurations projected
  over the 10 s desktop target.
- **LeanZK** (reference only): at each design's `g26` gas-cheapest FRI setting, Experiment 12's
  LeanZK prover over a proxy AIR with the design's shape (width, aux columns, degree,
  constraint count) and Experiment 12's prototype verifier. Sizes and gas are representative of
  the layout; LeanZK is not production ZK (see `docs/LEANZK.md`).

Machine: AMD EPYC 4584PX (Zen 4).

## Reproduce

The drivers expect a workspace mounted at `/work` inside `docker.io/library/rust:1.96.0-bookworm`
with `CARGO_TARGET_DIR=/work/target`, Foundry 1.9.0 on `PATH` and Node 22 in `/work/node`:

| Path | Contents |
|---|---|
| `/work/src` | this directory |
| `/work/repo` | the repository at `main`, after `forge build`; its `prover/` built into `/work/target` (`monad-pq-prover`, the exporter) |
| `/work/repo12` | tag `research-archive-exp12`, after `forge build`; `prover/` and `research/lean-zk/prover` built into `/work/target12` (LeanZK reference only) |
| `/work/results` | outputs |

```bash
cd /work/src/prover && cargo build --release
rustup target add wasm32-wasip1
CARGO_TARGET_DIR=/work/target-simd RUSTFLAGS="-C link-arg=-zstack-size=8388608 -C target-feature=+simd128" \
  cargo build --release --no-default-features --target wasm32-wasip1
cd /work/src
/work/target/release/exp13 check > /work/results/check.jsonl
/work/target/release/exp13 shape > /work/results/shape.jsonl
python3 sweep.py shapes && python3 sweep.py queries && python3 sweep.py sizes
python3 sweep.py gas           # gas, gas-uncapped and verify can run as several workers at once
python3 sweep.py gas-uncapped
python3 sweep.py picks && python3 sweep.py verify && python3 sweep.py decompose && python3 sweep.py lean
python3 onchain/estimate.py /work/results/shape.jsonl /work/results/gas.jsonl > /work/results/onchain_estimate.json
```

Gas per KoalaBear⁵ operation: copy `onchain/EF5OpGas.t.sol` into the repository's `test/` and run
`forge test --match-contract EF5OpGas -vv`.

Timing runs on the host (it starts one container per proof under `/data/pq-shared/timing.lock`;
`EXP13_WORK` is the host directory mounted as `/work`), then the report reads the results:

```bash
python3 timing.py plan && python3 timing.py run && python3 timing.py rerun && python3 timing.py summary
python3 report.py /work/results
```

## Files

| Path | Contents |
|---|---|
| `prover/src/narrow.rs` | The two narrow AIRs and their trace generation. |
| `prover/src/keccak.rs` | Reference Keccak-f[1600] with every intermediate of every round. |
| `prover/src/design.rs` | The three designs behind one interface (trace, inputs/outputs). |
| `prover/src/checks.rs` | Test vectors, constraint checks, mutations. |
| `prover/src/prove.rs`, `config.rs`, `count.rs` | Real proofs under `HidingFriPcs`, part-by-part byte counts. |
| `prover/src/security.rs` | `p3-security` reports and the query solver, with the LogUp term. |
| `prover/src/ops.rs` | Operation counts of the constraint DAG. |
| `sweep.py`, `timing.py`, `report.py` | Sweep, timing and report drivers. |
| `onchain/` | Gas per KoalaBear⁵ operation and the on-chain evaluation projection. |
| `results/exp13.json` | Summary for later FRI re-sweeps: per design shape, committed layout (`exporter_batches`), op counts, picks, matched comparison, LeanZK reference. |
| `results/grid.csv` | Every design and FRI setting: queries, proven bits and binding term, proof bytes, calldata, measured PCS gas (and whether it is over the 30M cap), native peak memory. |
| `results/*.jsonl`, `*.json`, `*.jsonl.gz` | Raw outputs of each step (`sizes`, `gas` and `gas_uncapped` compressed). |
