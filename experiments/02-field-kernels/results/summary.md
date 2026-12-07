### On-chain cost per operation (execution gas, Monad rules)

Each figure is (slope of gas in n for the kernel − slope of the empty loop) / unroll, over 23 transactions per kernel (n₁, 2n₁ and 20 inputs at 3n₁, plus a non-canonical variant), with zero spread and zero residual from a line. Every input read from calldata is range-checked; operands already in registers are not.

| Field | Bytes | add | mul | mul by base | inverse (Fermat / MODEXP) | load + range check | range check alone | sumcheck round deg 2 / 3 | 16-element base leaf |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| KoalaBear⁴ | 16 | 44.8 | 433.8 | 150.5 | 2,255 / 2,239 | 62.9 | 38.5 | 1,436 / 2,039 | 164 |
| KoalaBear⁵ | 20 | 44.8 | 684.8 | 191.5 | 4,857 / 4,952 | 62.9 | 38.5 | 2,040 / 2,879 | 164 |
| KoalaBear⁶ | 24 | 44.8 | 1,915.8 | 232.5 | 11,835 / 11,930 | 62.9 | 38.5 | 4,552 / 6,631 | 164 |
| KoalaBear⁸ | 32 | 44.8 | 2,444.8 | 302.5 | 18,147 / 17,927 | 56.9 | 40.0 | 5,653 / 8,255 | 164 |
| BabyBear⁴ | 16 | 44.8 | 433.8 | 150.5 | 2,255 / 2,239 | 62.9 | 38.5 | 1,436 / 2,039 | 164 |
| BabyBear⁵ | 20 | 44.8 | 611.8 | 191.5 | 3,612 / 3,630 | 62.9 | 38.5 | 1,890 / 2,660 | 164 |
| Goldilocks² | 16 | 99.6 | 188.8 | 81.6 | 1,719 / 1,422 | 86.9 | 62.5 | 1,168 / 1,686 | 575 |
| Goldilocks³ | 24 | 162.0 | 348.8 | 133.5 | 2,400 / 2,109 | 122.9 | 98.5 | 2,023 / 2,879 | 575 |
| Mersenne-31⁴ | 16 | 44.8 | 523.8 | 150.5 | 2,654 / 2,661 | 62.9 | 38.5 | 1,622 / 2,312 | 164 |
| P191 | 24 | 20.8 | 20.8 | 18.5 | 4,092 / 3,233 | 44.9 | 21.2 | 331 / 443 | 617 |
| BN254 Fr | 32 | 20.8 | 20.8 | 18.5 | 5,274 / 4,241 | 38.9 | 22.0 | 319 / 425 | 557 |
| GF(2^128) | 16 | 1.9 | 641.8 | 639.9 | 52,142 / — | 21.0 | 0.0 | 1,427 / 2,113 | 127 |

GF(2^128) addition is one XOR (3 gas plus stack work); its figure is below that because solc cancels part of the unrolled XOR chain, so read it as "a few gas". GF(2^128) has no subfield, so its multiplication by a base element is a full one.

Compiler configuration that gave each mul above (both raw outputs are in `results/solc-*`): BabyBear⁴ no-yul-steps, BabyBear⁵ no-yul-steps, BN254 Fr default, GF(2^128) no-yul-steps, Goldilocks² default, Goldilocks³ no-yul-steps, KoalaBear⁴ no-yul-steps, KoalaBear⁵ no-yul-steps, KoalaBear⁶ no-yul-steps, KoalaBear⁸ default, Mersenne-31⁴ no-yul-steps, P191 default.

### Keccak-256 Merkle steps (32-byte digests, path from calldata)

| Step | Execution gas per step | Per binary level | Calldata per step |
|---|---:|---:|---|
| 2-to-1 | 121 | 121 | 1 sibling digest: 32 B, ≈1,278 gas at the floor |
| 4-to-1 | 157 | 78.5 | 3 sibling digests: 96 B, ≈3,835 gas at the floor |

### Calldata per element

Floor = 10 gas per zero byte, 40 per nonzero byte (EIP-7623, applies on Monad); standard = 4 / 16. Expected nonzero bytes are for uniformly random canonical elements.

| Field | Bytes per element | Expected nonzero bytes | Floor gas | Standard gas | Sending one element ÷ multiplying it | Base-field element: bytes, floor gas |
|---|---:|---:|---:|---:|---:|---|
| KoalaBear⁴ | 16 | 15.92 | 638 | 255 | 1.5× | 4 B, 159 |
| KoalaBear⁵ | 20 | 19.9 | 797 | 319 | 1.2× | 4 B, 159 |
| KoalaBear⁶ | 24 | 23.88 | 956 | 383 | 0.5× | 4 B, 159 |
| KoalaBear⁸ | 32 | 31.84 | 1,275 | 510 | 0.5× | 4 B, 159 |
| BabyBear⁴ | 16 | 15.92 | 638 | 255 | 1.5× | 4 B, 159 |
| BabyBear⁵ | 20 | 19.9 | 797 | 319 | 1.3× | 4 B, 159 |
| Goldilocks² | 16 | 15.94 | 638 | 255 | 3.4× | 8 B, 319 |
| Goldilocks³ | 24 | 23.91 | 957 | 383 | 2.7× | 8 B, 319 |
| Mersenne-31⁴ | 16 | 15.92 | 638 | 255 | 1.2× | 4 B, 159 |
| P191 | 24 | 23.9 | 957 | 383 | 46.1× | 24 B, 957 |
| BN254 Fr | 32 | 31.86 | 1,276 | 510 | 61.5× | 32 B, 1,276 |
| GF(2^128) | 16 | 15.94 | 638 | 255 | 1.0× | 16 B, 638 |

### Hypothesis check: small-field extension ÷ P191, per operation

| Field | mul | add | inverse (best of two) | load + check | sumcheck round deg 2 | sumcheck round deg 3 |
|---|---:|---:|---:|---:|---:|---:|
| KoalaBear⁴ | 20.9× | 2.2× | 0.69× | 1.40× | 4.3× | 4.6× |
| KoalaBear⁵ | 33.0× | 2.2× | 1.50× | 1.40× | 6.2× | 6.5× |
| KoalaBear⁶ | 92.3× | 2.2× | 3.66× | 1.40× | 13.8× | 15.0× |
| KoalaBear⁸ | 117.8× | 2.2× | 5.55× | 1.27× | 17.1× | 18.6× |
| BabyBear⁴ | 20.9× | 2.2× | 0.69× | 1.40× | 4.3× | 4.6× |
| BabyBear⁵ | 29.5× | 2.2× | 1.12× | 1.40× | 5.7× | 6.0× |
| Goldilocks² | 9.1× | 4.8× | 0.44× | 1.94× | 3.5× | 3.8× |
| Goldilocks³ | 16.8× | 7.8× | 0.65× | 2.74× | 6.1× | 6.5× |
| Mersenne-31⁴ | 25.2× | 2.2× | 0.82× | 1.40× | 4.9× | 5.2× |

### Reach: proven bits of one fold's proximity-gap term, n = 2^24, m = 3

Bits = log₂|F| − log₂|E| (lines, no grinding), as the range over rates 1/2 … 1/16 (worst first). 'Largest n' is the largest domain 2^16 … 2^24 that reaches the target at every rate in that range; — means none.

| Field | log₂\|F\| | BCGM26 (n²) bits | largest n for 100 / 128 | BCHKS25 (n) bits | largest n for 100 / 128 | DKT26 (n) bits | largest n for 100 / 128 |
|---|---:|---:|---|---:|---|---:|---|
| KoalaBear⁴ | 124.0 | 58.9–63.4 | — / — | 85.5–90.0 | — / — | 89.1–92.1 | — / — |
| KoalaBear⁵ | 154.9 | 89.9–94.4 | 2^18 / — | 116.5–121.0 | 2^24 / — | 120.1–123.1 | 2^24 / 2^16 |
| KoalaBear⁶ | 185.9 | 120.9–125.4 | 2^24 / 2^20 | 147.5–152.0 | 2^24 / 2^24 | 151.1–154.1 | 2^24 / 2^24 |
| KoalaBear⁸ | 247.9 | 182.8–187.3 | 2^24 / 2^24 | 209.5–214.0 | 2^24 / 2^24 | 213.1–216.1 | 2^24 / 2^24 |
| BabyBear⁴ | 123.6 | 58.6–63.1 | — / — | 85.2–89.7 | — / — | 88.8–91.8 | — / — |
| BabyBear⁵ | 154.5 | 89.5–94.0 | 2^18 / — | 116.1–120.6 | 2^24 / — | 119.7–122.7 | 2^24 / — |
| Goldilocks² | 128.0 | 62.9–67.4 | — / — | 89.5–94.0 | — / — | 93.2–96.2 | 2^17 / — |
| Goldilocks³ | 192.0 | 126.9–131.4 | 2^24 / 2^23 | 153.5–158.0 | 2^24 / 2^24 | 157.2–160.2 | 2^24 / 2^24 |
| Mersenne-31⁴ | 124.0 | 58.9–63.4 | — / — | 85.5–90.0 | — / — | 89.2–92.2 | — / — |
| P191 | 191.0 | 125.9–130.4 | 2^24 / 2^22 | 152.5–157.0 | 2^24 / 2^24 | 156.2–159.2 | 2^24 / 2^24 |
| BN254 Fr | 253.6 | 188.5–193.0 | 2^24 / 2^24 | 215.1–219.6 | 2^24 / 2^24 | 218.8–221.8 | 2^24 / 2^24 |
| GF(2^128) | 128.0 | 62.9–67.4 | — / — | 89.5–94.0 | — / — | 93.2–96.2 | 2^17 / — |

### Client: one operation, single thread, scalar code

Native: rustc 1.96.0 (ac68faa20 2026-05-25), aarch64, best of 7 runs; WASM: wasm32-wasip1 on Node v26.13.1 (V8). Latency is a dependent chain (x ← x·y); throughput is 8 independent chains. Load average at the start: 11.93 native, 11.32 WASM (other experiments were running on this 16-core machine; one thread is measured). KoalaBear⁶ is this experiment's own schoolbook code without delayed reduction, because Plonky3 has none, so it is an upper bound; Plonky3's tuned KoalaBear⁸ shows what a tuned higher degree costs.

| Field | mul latency (ns) | mul throughput (ns) | add (ns) | inverse (ns) | WASM mul latency (ns) | WASM mul throughput (ns) | WASM inverse (ns) |
|---|---:|---:|---:|---:|---:|---:|---:|
| KoalaBear⁴ | 8.96 | 2.15 | 1.69 | 170 | 7.54 | 5.71 | 178 |
| KoalaBear⁵ | 11.51 | 2.56 | 1.65 | 214 | 17.07 | 9.22 | 215 |
| KoalaBear⁶ | 58.88 | 29.83 | 1.68 | 462 | 39.30 | 34.57 | 484 |
| KoalaBear⁸ | 12.51 | 5.83 | 1.61 | 205 | 23.09 | 20.99 | 199 |
| BabyBear⁴ | 9.70 | 2.57 | 1.63 | 165 | 7.42 | 5.62 | 167 |
| BabyBear⁵ | 12.46 | 2.48 | 1.63 | 193 | 15.85 | 8.32 | 193 |
| Goldilocks² | 3.60 | 1.64 | 0.86 | 283 | 12.76 | 6.78 | 330 |
| Goldilocks³ | 5.87 | 3.97 | 0.97 | 303 | 16.51 | 14.05 | 378 |
| Mersenne-31⁴ | 7.38 | 4.90 | 1.64 | 163 | 12.58 | 7.34 | 165 |
| P191 | 7.12 | 6.14 | 0.82 | 1702 | 21.17 | 20.57 | 2,115 |
| BN254 Fr | 13.03 | 11.25 | 1.09 | 2652 | 42.73 | 42.73 | 3,506 |
| GF(2^128) | 6.71 | 0.75 | 0.14 | 135 | 43.69 | 37.91 | 215 |
| KoalaBear (base field) | 3.53 | 0.53 | 0.82 | 136 | 4.35 | 0.57 | 272 |

