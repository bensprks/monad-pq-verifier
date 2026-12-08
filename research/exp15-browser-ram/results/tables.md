`†`: over the 10 s desktop target. All times are medians of 3 runs (6 where Chromium ran a pick in two suites); memory is the most the wasm instance's linear memory reached (browsers, V8) or peak RSS (native).

## Browsers: Experiment 12's six cheapest LeanZK picks, streaming prover, real grinding

Headless browsers on 4 cores / 8 GB (Linux x86-64), 4 threads. WebKit is a desktop-Linux WebKit (JavaScriptCore) proxy, not iOS Safari. Experiment 12's column is its projection for an average device, kept for comparison.

| Pick | Chromium | Firefox | WebKit | Native, 4 threads | Exp12 projection |
|---|---:|---:|---:|---:|---:|
| `lean/keccak-air-reshaped/100/pow` | 11.5 s†, 269 MiB | 12.7 s†, 269 MiB | 16.7 s†, 269 MiB | 5.2 s | 9.1 s |
| `lean/keccak-air-reshaped/128/pow` | 10.2 s†, 269 MiB | 11.2 s†, 269 MiB | 14.8 s†, 269 MiB | 4.9 s | 10.9 s |
| `lean/state-floor/100/pow` | 12.5 s†, 461 MiB | 13.7 s†, 461 MiB | 17.5 s†, 461 MiB | 6.3 s | 12.3 s |
| `lean/state-floor/128/pow` | 13.6 s†, 461 MiB | 14.9 s†, 461 MiB | 19.2 s†, 461 MiB | 6.5 s | 12.3 s |
| `lean/zisk-narrow/100/pow` | 12.8 s†, 273 MiB | 14.0 s†, 273 MiB | 18.5 s†, 273 MiB | 5.7 s | 10.2 s |
| `lean/zisk-narrow/128/pow` | 9.1 s, 273 MiB | 10.0 s†, 273 MiB | 13.2 s†, 273 MiB | 4.8 s | 12.0 s |

## Browsers: Experiment 12's six cheapest `HidingFriPcs` picks, streaming prover, real grinding

Headless browsers on 4 cores / 8 GB (Linux x86-64), 4 threads. WebKit is a desktop-Linux WebKit (JavaScriptCore) proxy, not iOS Safari. Experiment 12's column is its projection for an average device, kept for comparison.

| Pick | Chromium | Firefox | WebKit | Native, 4 threads | Exp12 projection |
|---|---:|---:|---:|---:|---:|
| `baseline/keccak-air-reshaped/100/pow` | 8.8 s, 186 MiB | 9.9 s, 186 MiB | 12.3 s†, 186 MiB | 4.4 s | 11.9 s |
| `baseline/keccak-air-reshaped/128/pow` | 9.3 s, 186 MiB | 10.3 s†, 186 MiB | 13.0 s†, 186 MiB | 4.5 s | 11.9 s |
| `baseline/state-floor/100/pow` | 9.3 s, 273 MiB | 10.5 s†, 273 MiB | 13.0 s†, 273 MiB | 5.3 s | 11.4 s |
| `baseline/state-floor/128/pow` | 9.0 s, 273 MiB | 10.1 s†, 273 MiB | 12.5 s†, 273 MiB | 5.3 s | 13.2 s |
| `baseline/zisk-narrow/100/pow` | 16.3 s†, 206 MiB | 17.8 s†, 204 MiB | 23.5 s†, 204 MiB | 6.4 s | 11.2 s |
| `baseline/zisk-narrow/128/pow` | 7.8 s, 190 MiB | 8.8 s, 190 MiB | 10.9 s†, 190 MiB | 4.4 s | 13.0 s |

## Browsers: stock vs streaming prover (1-bit grinding, Experiment 12's measured setting)

| Pick | Chromium: stock → streaming | Firefox: stock → streaming | WebKit: stock → streaming |
|---|---:|---:|---:|
| `lean/keccak-air-reshaped/100/pow1` | 8.8 s, 2.43 GiB → 5.3 s, 269 MiB | 8.9 s, 2.43 GiB → 5.9 s, 269 MiB | 9.9 s, 2.43 GiB → 7.5 s, 269 MiB |
| `lean/keccak-air-reshaped/128/pow1` | 8.7 s, 2.43 GiB → 5.4 s, 269 MiB | 8.9 s, 2.43 GiB → 5.9 s, 269 MiB | 9.7 s, 2.43 GiB → 7.5 s, 269 MiB |
| `lean/state-floor/100/pow1` | 11.8 s, 3.24 GiB → 6.9 s, 461 MiB | 11.9 s, 3.24 GiB → 7.8 s, 461 MiB | 12.5 s, 3.24 GiB → 9.2 s, 461 MiB |
| `lean/state-floor/128/pow1` | 11.8 s, 3.24 GiB → 6.9 s, 461 MiB | 11.9 s, 3.24 GiB → 7.8 s, 461 MiB | 12.9 s, 3.24 GiB → 9.2 s, 461 MiB |
| `lean/zisk-narrow/100/pow1` | 9.4 s, 2.68 GiB → 5.7 s, 273 MiB | 9.4 s, 2.68 GiB → 6.4 s, 273 MiB | 10.7 s, 2.68 GiB → 8.1 s, 273 MiB |
| `lean/zisk-narrow/128/pow1` | 9.3 s, 2.68 GiB → 5.7 s, 273 MiB | 9.3 s, 2.68 GiB → 6.4 s, 273 MiB | 10.7 s, 2.68 GiB → 8.2 s, 273 MiB |

## Chromium: all 24 Experiment 12 browser picks, streaming prover, real grinding

| Pick | Time | Peak memory | Exp12 projection |
|---|---:|---:|---:|
| `avg_15s/baseline/keccak-air-reshaped/100/pow` | 8.6 s | 151 MiB | 12.7 s |
| `avg_15s/baseline/keccak-air-reshaped/128/pow` | 9.5 s | 157 MiB | 14.4 s |
| `avg_15s/baseline/state-floor/100/pow` | 8.3 s | 145 MiB | 13.3 s |
| `avg_15s/baseline/state-floor/128/pow` | 11.9 s† | 132 MiB | 13.2 s |
| `avg_15s/baseline/zisk-narrow/100/pow` | 8.4 s | 159 MiB | 15.0 s |
| `avg_15s/baseline/zisk-narrow/128/pow` | 8.5 s | 169 MiB | 14.6 s |
| `avg_15s/lean/keccak-air-reshaped/100/pow` | 9.9 s | 232 MiB | 13.5 s |
| `avg_15s/lean/keccak-air-reshaped/128/pow` | 9.2 s | 232 MiB | 13.5 s |
| `avg_15s/lean/state-floor/100/pow` | 10.6 s† | 400 MiB | 13.8 s |
| `avg_15s/lean/state-floor/128/pow` | 7.6 s | 214 MiB | 11.1 s |
| `avg_15s/lean/zisk-narrow/100/pow` | 8.6 s | 239 MiB | 13.6 s |
| `avg_15s/lean/zisk-narrow/128/pow` | 8.0 s | 256 MiB | 13.7 s |
| `cheapest_avg_15s/baseline/keccak-air-reshaped/100/pow` | 8.8 s | 186 MiB | 11.9 s |
| `cheapest_avg_15s/baseline/keccak-air-reshaped/128/pow` | 9.3 s | 186 MiB | 11.9 s |
| `cheapest_avg_15s/baseline/state-floor/100/pow` | 9.3 s | 273 MiB | 11.4 s |
| `cheapest_avg_15s/baseline/state-floor/128/pow` | 9.0 s | 273 MiB | 13.2 s |
| `cheapest_avg_15s/baseline/zisk-narrow/100/pow` | 16.3 s† | 206 MiB | 11.2 s |
| `cheapest_avg_15s/baseline/zisk-narrow/128/pow` | 7.8 s | 190 MiB | 13.0 s |
| `cheapest_avg_15s/lean/keccak-air-reshaped/100/pow` | 11.5 s† | 269 MiB | 9.1 s |
| `cheapest_avg_15s/lean/keccak-air-reshaped/128/pow` | 10.2 s† | 269 MiB | 10.9 s |
| `cheapest_avg_15s/lean/state-floor/100/pow` | 12.5 s† | 461 MiB | 12.3 s |
| `cheapest_avg_15s/lean/state-floor/128/pow` | 13.6 s† | 461 MiB | 12.3 s |
| `cheapest_avg_15s/lean/zisk-narrow/100/pow` | 12.8 s† | 273 MiB | 10.2 s |
| `cheapest_avg_15s/lean/zisk-narrow/128/pow` | 9.1 s | 273 MiB | 12.0 s |

## Native, 4 threads: stock vs streaming, real grinding (native x86-64, 4 cores / 8 GB container)

| Pick | Stock | Stock peak | Streaming | Streaming peak | Identical proofs |
|---|---:|---:|---:|---:|:---:|
| `avg_15s/baseline/keccak-air-reshaped/100/pow` | 6.3 s | 2.90 GiB | 4.7 s | 127 MiB | yes |
| `avg_15s/baseline/keccak-air-reshaped/128/pow` | 6.6 s | 2.90 GiB | 4.9 s | 139 MiB | yes |
| `avg_15s/baseline/state-floor/100/pow` | 5.6 s | 2.68 GiB | 4.3 s | 127 MiB | yes |
| `avg_15s/baseline/state-floor/128/pow` | 6.4 s | 2.68 GiB | 5.2 s | 117 MiB | yes |
| `avg_15s/baseline/zisk-narrow/100/pow` | 7.0 s | 3.40 GiB | 5.2 s | 131 MiB | yes |
| `avg_15s/baseline/zisk-narrow/128/pow` | 7.0 s | 3.40 GiB | 5.2 s | 144 MiB | yes |
| `avg_15s/lean/keccak-air-reshaped/100/pow` | 6.0 s | 3.01 GiB | 5.2 s | 223 MiB | yes |
| `avg_15s/lean/keccak-air-reshaped/128/pow` | 5.7 s | 3.01 GiB | 5.0 s | 223 MiB | yes |
| `avg_15s/lean/state-floor/100/pow` | 6.9 s | 3.94 GiB | 6.2 s | 392 MiB | yes |
| `avg_15s/lean/state-floor/128/pow` | 4.9 s | 2.71 GiB | 4.1 s | 199 MiB | yes |
| `avg_15s/lean/zisk-narrow/100/pow` | 6.3 s | 3.51 GiB | 5.3 s | 225 MiB | yes |
| `avg_15s/lean/zisk-narrow/128/pow` | 6.2 s | 3.52 GiB | 5.2 s | 247 MiB | yes |
| `cheapest_avg_15s/baseline/keccak-air-reshaped/100/pow` | 5.6 s | 2.29 GiB | 4.4 s | 165 MiB | yes |
| `cheapest_avg_15s/baseline/keccak-air-reshaped/128/pow` | 5.7 s | 2.29 GiB | 4.5 s | 165 MiB | yes |
| `cheapest_avg_15s/baseline/state-floor/100/pow` | 6.6 s | 3.16 GiB | 5.3 s | 251 MiB | yes |
| `cheapest_avg_15s/baseline/state-floor/128/pow` | 6.5 s | 3.16 GiB | 5.3 s | 252 MiB | yes |
| `cheapest_avg_15s/baseline/zisk-narrow/100/pow` | 7.2 s | 2.12 GiB | 6.4 s | 185 MiB | yes |
| `cheapest_avg_15s/baseline/zisk-narrow/128/pow` | 5.7 s | 2.54 GiB | 4.4 s | 169 MiB | yes |
| `cheapest_avg_15s/lean/keccak-air-reshaped/100/pow` | 5.7 s | 2.40 GiB | 5.2 s | 251 MiB | yes |
| `cheapest_avg_15s/lean/keccak-air-reshaped/128/pow` | 5.3 s | 2.40 GiB | 4.9 s | 251 MiB | yes |
| `cheapest_avg_15s/lean/state-floor/100/pow` | 6.5 s | 3.19 GiB | 6.3 s | 458 MiB | yes |
| `cheapest_avg_15s/lean/state-floor/128/pow` | 6.7 s | 3.19 GiB | 6.5 s | 457 MiB | yes |
| `cheapest_avg_15s/lean/zisk-narrow/100/pow` | 6.2 s | 2.65 GiB | 5.7 s | 255 MiB | yes |
| `cheapest_avg_15s/lean/zisk-narrow/128/pow` | 5.3 s | 2.65 GiB | 4.8 s | 254 MiB | yes |

## One thread in wasm32 (V8): stock vs streaming, 1-bit grinding (wasm32 on V8 (Node 22), 1 thread, same container)

Experiment 12 measured the same jobs with the stock prover as wasm32-wasip1 under V8 on the same CPU model.

| Pick | Exp12 stock | Stock | Streaming |
|---|---:|---:|---:|
| `lean/keccak-air-reshaped/100/pow1` | 21.9 s, 2.45 GiB | 19.7 s, 2.41 GiB | 15.8 s, 246 MiB |
| `lean/keccak-air-reshaped/128/pow1` | 22.0 s, 2.45 GiB | 19.7 s, 2.41 GiB | 15.3 s, 246 MiB |
| `lean/state-floor/100/pow1` | 26.4 s, 3.29 GiB | 25.2 s, 3.22 GiB | 19.3 s, 435 MiB |
| `lean/state-floor/128/pow1` | 26.6 s, 3.29 GiB | 23.9 s, 3.22 GiB | 19.3 s, 435 MiB |
| `lean/zisk-narrow/100/pow1` | 23.9 s, 2.70 GiB | 22.1 s, 2.66 GiB | 16.6 s, 250 MiB |
| `lean/zisk-narrow/128/pow1` | 23.9 s, 2.70 GiB | 22.0 s, 2.66 GiB | 16.7 s, 250 MiB |

## Time–memory trade-off (streaming, 1-bit grinding, native x86-64, 4 cores / 8 GB container)

`keep`: the lowest Merkle digest level kept (0 keeps leaf digests). `block`: log2 of the leaves computed at once (default: the polynomial's length).

| Pick | Setting | Time | Peak RSS |
|---|---|---:|---:|
| `baseline/keccak-air-reshaped/100/pow1` | block default, keep 0 | 4.1 s | 543 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block default, keep 3 | 3.9 s | 207 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block default, keep 6 | 3.8 s | 165 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block default, keep 9 | 3.9 s | 163 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block default, keep 12 | 4.0 s | 217 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block 11, keep 6 | 8.5 s | 152 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block 13, keep 6 | 4.8 s | 164 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block 17, keep 6 | 4.6 s | 174 MiB |
| `baseline/keccak-air-reshaped/100/pow1` | block 19, keep 6 | 4.9 s | 398 MiB |
| `lean/keccak-air-reshaped/100/pow1` | stock | 4.1 s | 2.40 GiB |
| `lean/keccak-air-reshaped/100/pow1` | block default, keep 0 | 4.1 s | 1007 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block default, keep 3 | 3.7 s | 335 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block default, keep 6 | 3.7 s | 251 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block default, keep 9 | 3.7 s | 240 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block default, keep 12 | 3.7 s | 248 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block 11, keep 6 | 8.2 s | 222 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block 13, keep 6 | 4.5 s | 234 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block 17, keep 6 | 3.8 s | 260 MiB |
| `lean/keccak-air-reshaped/100/pow1` | block 19, keep 6 | 4.4 s | 295 MiB |
| `lean/state-floor/100/pow1` | stock | 5.2 s | 3.19 GiB |
| `lean/state-floor/100/pow1` | block default, keep 0 | 5.4 s | 1.43 GiB |
| `lean/state-floor/100/pow1` | block default, keep 3 | 4.9 s | 570 MiB |
| `lean/state-floor/100/pow1` | block default, keep 6 | 4.9 s | 458 MiB |
| `lean/state-floor/100/pow1` | block default, keep 9 | 4.9 s | 443 MiB |
| `lean/state-floor/100/pow1` | block default, keep 12 | 4.9 s | 442 MiB |
| `lean/state-floor/100/pow1` | block 11, keep 6 | 10.7 s | 411 MiB |
| `lean/state-floor/100/pow1` | block 13, keep 6 | 6.0 s | 422 MiB |
| `lean/state-floor/100/pow1` | block 17, keep 6 | 5.1 s | 471 MiB |
| `lean/state-floor/100/pow1` | block 19, keep 6 | 5.9 s | 480 MiB |

## Where the memory goes: peak heap by the end of each phase (heap-counting build)

| Pick | Prover | Trace commit | Quotient | Quotient commit | Open (FRI) |
|---|---|---:|---:|---:|---:|
| `lean/keccak-air-reshaped/100/pow` | stock | 1.44 GiB | 1.45 GiB | 2.08 GiB | 2.39 GiB |
| `lean/keccak-air-reshaped/100/pow` | stream | 36 MiB | 55 MiB | 55 MiB | 245 MiB |
| `lean/keccak-air-reshaped/128/pow` | stock | 1.44 GiB | 1.45 GiB | 2.08 GiB | 2.39 GiB |
| `lean/keccak-air-reshaped/128/pow` | stream | 36 MiB | 55 MiB | 55 MiB | 245 MiB |
| `lean/state-floor/100/pow` | stock | 1.44 GiB | 1.44 GiB | 2.56 GiB | 3.19 GiB |
| `lean/state-floor/100/pow` | stream | 51 MiB | 52 MiB | 59 MiB | 434 MiB |
| `lean/state-floor/128/pow` | stock | 1.44 GiB | 1.44 GiB | 2.56 GiB | 3.19 GiB |
| `lean/state-floor/128/pow` | stream | 51 MiB | 52 MiB | 59 MiB | 434 MiB |
| `lean/zisk-narrow/100/pow` | stock | 1.69 GiB | 1.70 GiB | 2.33 GiB | 2.64 GiB |
| `lean/zisk-narrow/100/pow` | stream | 42 MiB | 65 MiB | 65 MiB | 247 MiB |
| `lean/zisk-narrow/128/pow` | stock | 1.69 GiB | 1.70 GiB | 2.33 GiB | 2.64 GiB |
| `lean/zisk-narrow/128/pow` | stream | 42 MiB | 65 MiB | 65 MiB | 247 MiB |

## Grinding: effective rate (Σ(witness + 1) / Σ time, Plonky3's smallest-witness search)

| Platform | Build | Threads | Rate | One 24-bit grind (expected) | One 26-bit grind (expected) |
|---|---|---:|---:|---:|---:|
| browser: headless Chromium (Chrome for Testing 159.0.8154.6), Linux x86-64, 4 cores / 8 GB | mt | 1 | 4.7 MH/s | 3.56 s | 14.22 s |
| browser: headless Chromium (Chrome for Testing 159.0.8154.6), Linux x86-64, 4 cores / 8 GB | mt | 4 | 18.0 MH/s | 0.93 s | 3.73 s |
| browser: headless Firefox 159.0, Linux x86-64, 4 cores / 8 GB | mt | 1 | 4.4 MH/s | 3.82 s | 15.29 s |
| browser: headless Firefox 159.0, Linux x86-64, 4 cores / 8 GB | mt | 4 | 16.4 MH/s | 1.02 s | 4.09 s |
| browser: headless WebKit (Playwright webkit-2388, WPE MiniBrowser; desktop-Linux WebKit proxy, not iOS Safari), Linux x86-64, 4 cores / 8 GB | mt | 1 | 3.1 MH/s | 5.34 s | 21.36 s |
| browser: headless WebKit (Playwright webkit-2388, WPE MiniBrowser; desktop-Linux WebKit proxy, not iOS Safari), Linux x86-64, 4 cores / 8 GB | mt | 4 | 12.0 MH/s | 1.40 s | 5.58 s |
| native x86-64, 4 cores / 8 GB container | native | 1 | 18.4 MH/s | 0.91 s | 3.65 s |
| native x86-64, 4 cores / 8 GB container | native | 4 | 73.1 MH/s | 0.23 s | 0.92 s |
| wasm32 on V8 (Node 22), 1 thread, same container | st | 1 | 5.0 MH/s | 3.33 s | 13.31 s |

