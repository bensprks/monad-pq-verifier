
### avg_15s

| Design | Profile | baseline | salt-per-leaf | one-mask | lean | lean-next | baseline-d25 | lean-d25 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | 103.9 KB (2^12, 1/256, 26q, 26b) | 102.3 KB (2^12, 1/256, 26q, 26b) | 78.4 KB (2^13, 1/256, 26q, 26b) | 68.7 KB (2^13, 1/512, 24q, 24b) | 67.8 KB (2^13, 1/512, 24q, 24b) | — | — |
| `state-floor` | 100 | 81.2 KB (2^12, 1/256, 19q, 26b) | 80.0 KB (2^12, 1/256, 19q, 26b) | 60.3 KB (2^13, 1/256, 19q, 26b) | 51.4 KB (2^14, 1/512, 17q, 24b) | 50.9 KB (2^14, 1/512, 17q, 24b) | 70.4 KB (2^14, 1/128, 22q, 24b) | 44.1 KB (2^14, 1/512, 17q, 24b) |
| `keccak-air-reshaped` | 128 | 141.2 KB (2^13, 1/128, 30q, 26b) | 137.0 KB (2^13, 1/128, 30q, 26b) | 112.3 KB (2^14, 1/128, 31q, 22b) | 91.2 KB (2^14, 1/256, 26q, 26b) | 90.4 KB (2^14, 1/256, 26q, 26b) | — | — |
| `keccak-air-reshaped` | 100 | 108.8 KB (2^13, 1/128, 22q, 24b) | 105.7 KB (2^13, 1/128, 22q, 24b) | 84.3 KB (2^14, 1/128, 22q, 24b) | 69.8 KB (2^14, 1/256, 19q, 26b) | 69.0 KB (2^14, 1/256, 19q, 26b) | 96.0 KB (2^13, 1/128, 22q, 24b) | 60.0 KB (2^14, 1/256, 19q, 26b) |
| `zisk-narrow` | 128 | 155.8 KB (2^13, 1/128, 31q, 22b) | 151.2 KB (2^14, 1/64, 35q, 26b) | 124.3 KB (2^13, 1/128, 30q, 26b) | 99.0 KB (2^14, 1/256, 27q, 22b) | 97.9 KB (2^14, 1/256, 27q, 22b) | — | — |
| `zisk-narrow` | 100 | 117.1 KB (2^13, 1/128, 22q, 24b) | 113.9 KB (2^14, 1/64, 25q, 26b) | 93.7 KB (2^15, 1/64, 25q, 26b) | 76.7 KB (2^14, 1/256, 20q, 22b) | 75.6 KB (2^14, 1/256, 20q, 22b) | 103.0 KB (2^14, 1/64, 25q, 26b) | 66.5 KB (2^14, 1/256, 20q, 22b) |

### avg_15s_a8

| Design | Profile | baseline | salt-per-leaf | one-mask | lean | lean-next | baseline-d25 | lean-d25 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | 104.9 KB (2^12, 1/256, 26q, 26b) | 103.4 KB (2^12, 1/256, 26q, 26b) | 78.5 KB (2^13, 1/256, 26q, 26b) | 69.2 KB (2^14, 1/512, 24q, 22b) | 68.7 KB (2^14, 1/512, 24q, 22b) | — | — |
| `state-floor` | 100 | 81.2 KB (2^12, 1/256, 19q, 26b) | 80.0 KB (2^12, 1/256, 19q, 26b) | 61.0 KB (2^13, 1/256, 19q, 26b) | 52.3 KB (2^14, 1/512, 17q, 24b) | 51.7 KB (2^13, 1/512, 17q, 24b) | 71.2 KB (2^13, 1/128, 22q, 24b) | 44.8 KB (2^14, 1/512, 17q, 24b) |
| `keccak-air-reshaped` | 128 | 141.2 KB (2^13, 1/128, 30q, 26b) | 137.0 KB (2^13, 1/128, 30q, 26b) | 113.9 KB (2^13, 1/128, 30q, 26b) | 91.2 KB (2^14, 1/256, 26q, 26b) | 90.5 KB (2^14, 1/256, 26q, 26b) | — | — |
| `keccak-air-reshaped` | 100 | 109.3 KB (2^13, 1/128, 22q, 24b) | 106.2 KB (2^13, 1/128, 22q, 24b) | 87.3 KB (2^14, 1/128, 22q, 24b) | 70.6 KB (2^14, 1/256, 19q, 26b) | 69.8 KB (2^14, 1/256, 19q, 26b) | 96.1 KB (2^13, 1/128, 22q, 24b) | 60.5 KB (2^14, 1/256, 19q, 26b) |
| `zisk-narrow` | 128 | 155.8 KB (2^13, 1/128, 31q, 22b) | 151.5 KB (2^13, 1/128, 31q, 22b) | 124.3 KB (2^13, 1/128, 30q, 26b) | 99.0 KB (2^14, 1/256, 27q, 22b) | 97.9 KB (2^14, 1/256, 27q, 22b) | — | — |
| `zisk-narrow` | 100 | 117.6 KB (2^13, 1/128, 22q, 24b) | 114.5 KB (2^13, 1/128, 22q, 24b) | 95.6 KB (2^15, 1/64, 25q, 26b) | 77.4 KB (2^14, 1/256, 20q, 22b) | 76.3 KB (2^14, 1/256, 20q, 22b) | 104.4 KB (2^13, 1/128, 22q, 24b) | 66.8 KB (2^14, 1/256, 20q, 22b) |

### avg_10s

| Design | Profile | baseline | salt-per-leaf | one-mask | lean | lean-next | baseline-d25 | lean-d25 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | 105.8 KB (2^13, 1/128, 30q, 26b) | 104.0 KB (2^13, 1/128, 30q, 26b) | 84.5 KB (2^13, 1/128, 30q, 26b) | 70.5 KB (2^13, 1/256, 26q, 26b) | 69.5 KB (2^13, 1/256, 26q, 26b) | — | — |
| `state-floor` | 100 | 81.5 KB (2^13, 1/128, 22q, 24b) | 80.2 KB (2^13, 1/128, 22q, 24b) | 64.7 KB (2^14, 1/128, 22q, 24b) | 54.0 KB (2^14, 1/256, 19q, 26b) | 53.5 KB (2^14, 1/256, 19q, 26b) | 71.1 KB (2^13, 1/128, 22q, 24b) | 46.5 KB (2^14, 1/256, 19q, 26b) |
| `keccak-air-reshaped` | 128 | 154.1 KB (2^14, 1/64, 36q, 22b) | 149.0 KB (2^14, 1/64, 36q, 22b) | 117.0 KB (2^13, 1/128, 31q, 22b) | 97.5 KB (2^13, 1/256, 27q, 22b) | 95.9 KB (2^13, 1/256, 27q, 22b) | — | — |
| `keccak-air-reshaped` | 100 | 116.4 KB (2^13, 1/64, 25q, 26b) | 112.9 KB (2^13, 1/64, 25q, 26b) | 89.7 KB (2^14, 1/64, 25q, 26b) | 75.5 KB (2^14, 1/128, 22q, 24b) | 74.7 KB (2^14, 1/128, 22q, 24b) | 101.8 KB (2^14, 1/64, 26q, 24b) | 65.1 KB (2^14, 1/128, 22q, 24b) |
| `zisk-narrow` | 128 | 169.8 KB (2^13, 1/64, 36q, 22b) | 164.8 KB (2^13, 1/64, 36q, 22b) | 127.7 KB (2^14, 1/64, 36q, 22b) | 103.3 KB (2^14, 1/128, 30q, 26b) | 102.2 KB (2^14, 1/128, 30q, 26b) | — | — |
| `zisk-narrow` | 100 | 129.6 KB (2^13, 1/64, 26q, 24b) | 126.0 KB (2^13, 1/64, 26q, 24b) | 97.3 KB (2^14, 1/64, 26q, 24b) | 79.7 KB (2^14, 1/128, 22q, 24b) | 78.6 KB (2^14, 1/128, 22q, 24b) | 115.5 KB (2^14, 1/32, 30q, 26b) | 69.3 KB (2^14, 1/128, 22q, 24b) |

### within_10s_optimistic

| Design | Profile | baseline | salt-per-leaf | one-mask | lean | lean-next | baseline-d25 | lean-d25 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | 102.8 KB (2^13, 1/128, 29q, 28b) | 101.1 KB (2^13, 1/128, 29q, 28b) | 78.4 KB (2^13, 1/256, 26q, 26b) | 66.5 KB (2^14, 1/512, 23q, 28b) | 65.7 KB (2^13, 1/512, 23q, 28b) | — | — |
| `state-floor` | 100 | 78.4 KB (2^13, 1/128, 21q, 28b) | 77.1 KB (2^13, 1/128, 21q, 28b) | 60.3 KB (2^13, 1/256, 19q, 26b) | 51.4 KB (2^14, 1/512, 17q, 24b) | 50.9 KB (2^14, 1/512, 17q, 24b) | 67.7 KB (2^14, 1/128, 21q, 28b) | 44.1 KB (2^14, 1/512, 17q, 24b) |
| `keccak-air-reshaped` | 128 | 137.3 KB (2^13, 1/128, 29q, 28b) | 133.2 KB (2^13, 1/128, 29q, 28b) | 106.1 KB (2^14, 1/128, 29q, 28b) | 91.2 KB (2^14, 1/256, 26q, 26b) | 90.4 KB (2^14, 1/256, 26q, 26b) | — | — |
| `keccak-air-reshaped` | 100 | 104.7 KB (2^13, 1/128, 21q, 28b) | 101.7 KB (2^13, 1/128, 21q, 28b) | 81.1 KB (2^14, 1/128, 21q, 28b) | 69.8 KB (2^14, 1/256, 19q, 26b) | 69.0 KB (2^14, 1/256, 19q, 26b) | 92.3 KB (2^13, 1/128, 21q, 28b) | 60.0 KB (2^14, 1/256, 19q, 26b) |
| `zisk-narrow` | 128 | 151.6 KB (2^13, 1/128, 30q, 26b) | 147.4 KB (2^13, 1/128, 30q, 26b) | 120.9 KB (2^13, 1/128, 29q, 28b) | 95.9 KB (2^14, 1/256, 26q, 26b) | 94.8 KB (2^14, 1/256, 26q, 26b) | — | — |
| `zisk-narrow` | 100 | 112.7 KB (2^13, 1/128, 21q, 28b) | 109.8 KB (2^13, 1/128, 21q, 28b) | 92.8 KB (2^13, 1/128, 21q, 28b) | 73.5 KB (2^14, 1/256, 19q, 26b) | 72.4 KB (2^14, 1/256, 19q, 26b) | 100.4 KB (2^13, 1/128, 21q, 28b) | 63.7 KB (2^14, 1/256, 19q, 26b) |

### within_10s_conservative

| Design | Profile | baseline | salt-per-leaf | one-mask | lean | lean-next | baseline-d25 | lean-d25 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | 105.8 KB (2^13, 1/128, 30q, 26b) | 104.0 KB (2^13, 1/128, 30q, 26b) | 82.1 KB (2^13, 1/128, 29q, 28b) | 70.0 KB (2^13, 1/512, 24q, 22b) | 69.0 KB (2^13, 1/512, 24q, 22b) | — | — |
| `state-floor` | 100 | 81.5 KB (2^13, 1/128, 22q, 24b) | 80.2 KB (2^13, 1/128, 22q, 24b) | 62.8 KB (2^13, 1/128, 21q, 28b) | 54.0 KB (2^14, 1/256, 19q, 26b) | 53.5 KB (2^14, 1/256, 19q, 26b) | 71.1 KB (2^13, 1/128, 22q, 24b) | 46.5 KB (2^14, 1/256, 19q, 26b) |
| `keccak-air-reshaped` | 128 | 150.4 KB (2^14, 1/64, 35q, 26b) | 145.5 KB (2^14, 1/64, 35q, 26b) | 117.0 KB (2^13, 1/128, 31q, 22b) | 94.7 KB (2^13, 1/256, 26q, 26b) | 93.1 KB (2^13, 1/256, 26q, 26b) | — | — |
| `keccak-air-reshaped` | 100 | 112.9 KB (2^14, 1/64, 25q, 26b) | 109.4 KB (2^14, 1/64, 25q, 26b) | 88.1 KB (2^13, 1/128, 22q, 24b) | 72.6 KB (2^14, 1/128, 21q, 28b) | 71.8 KB (2^14, 1/128, 21q, 28b) | 98.6 KB (2^14, 1/64, 25q, 26b) | 62.6 KB (2^14, 1/128, 21q, 28b) |
| `zisk-narrow` | 128 | 160.0 KB (2^14, 1/64, 36q, 22b) | 154.9 KB (2^14, 1/64, 36q, 22b) | 124.7 KB (2^14, 1/64, 35q, 26b) | 102.0 KB (2^15, 1/128, 30q, 26b) | 101.5 KB (2^15, 1/128, 30q, 26b) | — | — |
| `zisk-narrow` | 100 | 125.2 KB (2^14, 1/64, 27q, 20b) | 121.5 KB (2^14, 1/64, 27q, 20b) | 94.2 KB (2^14, 1/64, 25q, 26b) | 78.7 KB (2^15, 1/128, 22q, 24b) | 78.1 KB (2^15, 1/128, 22q, 24b) | 109.8 KB (2^14, 1/64, 27q, 20b) | 67.5 KB (2^15, 1/128, 22q, 24b) |

### within_5s_optimistic

| Design | Profile | baseline | salt-per-leaf | one-mask | lean | lean-next | baseline-d25 | lean-d25 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | 105.8 KB (2^13, 1/128, 30q, 26b) | 104.0 KB (2^13, 1/128, 30q, 26b) | 80.9 KB (2^13, 1/256, 27q, 22b) | 68.7 KB (2^13, 1/512, 24q, 24b) | 67.8 KB (2^13, 1/512, 24q, 24b) | — | — |
| `state-floor` | 100 | 81.5 KB (2^13, 1/128, 22q, 24b) | 80.2 KB (2^13, 1/128, 22q, 24b) | 62.9 KB (2^13, 1/256, 20q, 22b) | 52.7 KB (2^13, 1/512, 17q, 24b) | 51.7 KB (2^13, 1/512, 17q, 24b) | 70.4 KB (2^14, 1/128, 22q, 24b) | 45.6 KB (2^13, 1/512, 17q, 24b) |
| `keccak-air-reshaped` | 128 | 149.1 KB (2^13, 1/128, 31q, 22b) | 144.6 KB (2^13, 1/128, 32q, 20b) | 114.2 KB (2^13, 1/128, 30q, 26b) | 94.1 KB (2^14, 1/256, 27q, 22b) | 93.1 KB (2^13, 1/256, 26q, 26b) | — | — |
| `keccak-air-reshaped` | 100 | 112.9 KB (2^13, 1/128, 23q, 20b) | 109.4 KB (2^14, 1/64, 25q, 26b) | 88.1 KB (2^13, 1/128, 22q, 24b) | 72.9 KB (2^14, 1/256, 20q, 22b) | 72.1 KB (2^14, 1/256, 20q, 22b) | 98.6 KB (2^14, 1/64, 25q, 26b) | 62.6 KB (2^14, 1/256, 20q, 22b) |
| `zisk-narrow` | 128 | 160.0 KB (2^14, 1/64, 36q, 22b) | 154.9 KB (2^14, 1/64, 36q, 22b) | 124.7 KB (2^14, 1/64, 35q, 26b) | 102.0 KB (2^15, 1/128, 30q, 26b) | 101.5 KB (2^15, 1/128, 30q, 26b) | — | — |
| `zisk-narrow` | 100 | 121.3 KB (2^14, 1/64, 26q, 24b) | 117.7 KB (2^14, 1/64, 26q, 24b) | 94.2 KB (2^14, 1/64, 25q, 26b) | 78.7 KB (2^15, 1/128, 22q, 24b) | 78.1 KB (2^15, 1/128, 22q, 24b) | 106.4 KB (2^14, 1/64, 26q, 24b) | 67.5 KB (2^15, 1/128, 22q, 24b) |

### within_10s_optimistic_24_bits

| Design | Profile | baseline | salt-per-leaf | one-mask | lean | lean-next | baseline-d25 | lean-d25 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | 106.9 KB (2^12, 1/256, 27q, 22b) | 105.3 KB (2^12, 1/256, 27q, 22b) | 80.9 KB (2^13, 1/256, 27q, 22b) | 68.7 KB (2^13, 1/512, 24q, 24b) | 67.8 KB (2^13, 1/512, 24q, 24b) | — | — |
| `state-floor` | 100 | 81.5 KB (2^13, 1/128, 22q, 24b) | 80.2 KB (2^13, 1/128, 22q, 24b) | 62.9 KB (2^13, 1/256, 20q, 22b) | 51.4 KB (2^14, 1/512, 17q, 24b) | 50.9 KB (2^14, 1/512, 17q, 24b) | 70.4 KB (2^14, 1/128, 22q, 24b) | 44.1 KB (2^14, 1/512, 17q, 24b) |
| `keccak-air-reshaped` | 128 | 145.2 KB (2^13, 1/128, 31q, 22b) | 140.8 KB (2^13, 1/128, 31q, 22b) | 112.3 KB (2^14, 1/128, 31q, 22b) | 94.1 KB (2^14, 1/256, 27q, 22b) | 93.4 KB (2^14, 1/256, 27q, 22b) | — | — |
| `keccak-air-reshaped` | 100 | 108.8 KB (2^13, 1/128, 22q, 24b) | 105.7 KB (2^13, 1/128, 22q, 24b) | 84.3 KB (2^14, 1/128, 22q, 24b) | 72.9 KB (2^14, 1/256, 20q, 22b) | 72.1 KB (2^14, 1/256, 20q, 22b) | 96.0 KB (2^13, 1/128, 22q, 24b) | 62.6 KB (2^14, 1/256, 20q, 22b) |
| `zisk-narrow` | 128 | 155.8 KB (2^13, 1/128, 31q, 22b) | 151.5 KB (2^13, 1/128, 31q, 22b) | 127.7 KB (2^13, 1/128, 31q, 22b) | 99.0 KB (2^14, 1/256, 27q, 22b) | 97.9 KB (2^14, 1/256, 27q, 22b) | — | — |
| `zisk-narrow` | 100 | 117.1 KB (2^13, 1/128, 22q, 24b) | 114.0 KB (2^13, 1/128, 22q, 24b) | 96.4 KB (2^13, 1/128, 22q, 24b) | 76.7 KB (2^14, 1/256, 20q, 22b) | 75.6 KB (2^14, 1/256, 20q, 22b) | 104.3 KB (2^13, 1/128, 22q, 24b) | 66.5 KB (2^14, 1/256, 20q, 22b) |

### Parts, 15 s on an average device


state-floor @ 128
  baseline         103.9 KB  rounds=[4] L=512 cap=0 avg=13.2s t8=5.4-11.2s mem=2.81GiB  random rows=1.0, trace rows=20.1, quotient rows=4.2, salts=3.1, input paths=38.5, fri siblings=7.8, fri salts=0.5, fri paths=9.5, out-of-domain values=8.7, commitments=0.1, final polynomial=10.2, proof-of-work witnesses=0.0, degree bits=0.0
  salt-per-leaf    102.3 KB  rounds=[4] L=512 cap=0 avg=13.2s t8=5.4-11.2s mem=2.81GiB  random rows=1.0, trace rows=20.1, quotient rows=4.2, salts=1.6, input paths=38.5, fri siblings=7.8, fri salts=0.5, fri paths=9.5, out-of-domain values=8.7, commitments=0.1, final polynomial=10.2, proof-of-work witnesses=0.0, degree bits=0.0
  one-mask          78.4 KB  rounds=[4, 3] L=128 cap=0 avg=13.5s t8=5.6-11.5s mem=2.94GiB  trace rows=9.8, quotient+R rows=2.6, salts=1.0, input paths=27.4, fri siblings=11.4, fri salts=1.0, fri paths=18.2, out-of-domain values=4.3, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  lean              68.7 KB  rounds=[4] L=512 cap=0 avg=11.1s t8=4.5-10.0s mem=2.76GiB  trace rows=9.1, quotient+R rows=1.4, salts=1.0, input paths=25.4, fri siblings=7.2, fri salts=0.5, fri paths=9.6, out-of-domain values=4.1, commitments=0.1, final polynomial=10.2, proof-of-work witnesses=0.0, degree bits=0.0
  lean-next         67.8 KB  rounds=[4] L=512 cap=0 avg=11.1s t8=4.5-10.0s mem=2.76GiB  trace rows=9.1, quotient+R rows=1.4, salts=1.0, input paths=25.4, fri siblings=7.2, fri salts=0.5, fri paths=9.6, out-of-domain values=3.2, commitments=0.1, final polynomial=10.2, proof-of-work witnesses=0.0, degree bits=0.0

state-floor @ 100
  baseline          81.2 KB  rounds=[3, 3] L=128 cap=0 avg=13.3s t8=5.5-11.3s mem=2.81GiB  random rows=0.8, trace rows=14.7, quotient rows=3.0, salts=2.3, input paths=29.0, fri siblings=5.3, fri salts=0.8, fri paths=13.9, out-of-domain values=8.7, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  salt-per-leaf     80.0 KB  rounds=[3, 3] L=128 cap=0 avg=13.3s t8=5.5-11.3s mem=2.81GiB  random rows=0.8, trace rows=14.7, quotient rows=3.0, salts=1.1, input paths=29.0, fri siblings=5.3, fri salts=0.8, fri paths=13.9, out-of-domain values=8.7, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  one-mask          60.3 KB  rounds=[4, 3] L=128 cap=0 avg=13.5s t8=5.6-11.5s mem=2.94GiB  trace rows=7.1, quotient+R rows=1.9, salts=0.8, input paths=20.6, fri siblings=8.4, fri salts=0.8, fri paths=13.9, out-of-domain values=4.3, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  lean              51.4 KB  rounds=[4, 3] L=128 cap=0 avg=13.8s t8=5.7-12.8s mem=3.77GiB  trace rows=3.3, quotient+R rows=1.0, salts=0.7, input paths=19.7, fri siblings=7.5, fri salts=0.7, fri paths=13.7, out-of-domain values=2.2, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  lean-next         50.9 KB  rounds=[4, 3] L=128 cap=0 avg=13.8s t8=5.7-12.8s mem=3.77GiB  trace rows=3.3, quotient+R rows=1.0, salts=0.7, input paths=19.7, fri siblings=7.5, fri salts=0.7, fri paths=13.7, out-of-domain values=1.7, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  baseline-d25      70.4 KB  rounds=[4, 3] L=256 cap=0 avg=11.3s t8=4.6-10.3s mem=2.97GiB  random rows=0.9, trace rows=4.6, quotient rows=3.5, salts=2.6, input paths=27.5, fri siblings=9.7, fri salts=0.9, fri paths=12.3, out-of-domain values=3.1, commitments=0.1, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  lean-d25          44.1 KB  rounds=[4, 3] L=128 cap=0 avg=13.8s t8=5.7-12.8s mem=3.77GiB  trace rows=3.3, quotient+R rows=1.0, salts=0.7, input paths=15.4, fri siblings=7.5, fri salts=0.7, fri paths=10.7, out-of-domain values=2.2, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0

keccak-air-reshaped @ 128
  baseline         141.2 KB  rounds=[3, 3] L=256 cap=0 avg=14.4s t8=5.9-12.4s mem=3.19GiB  random rows=1.2, trace rows=19.2, lookup rows=1.8, quotient rows=9.6, salts=6.6, input paths=58.5, fri siblings=8.4, fri salts=1.2, fri paths=20.6, out-of-domain values=8.8, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  salt-per-leaf    137.0 KB  rounds=[3, 3] L=256 cap=0 avg=14.4s t8=5.9-12.4s mem=3.19GiB  random rows=1.2, trace rows=19.2, lookup rows=1.8, quotient rows=9.6, salts=2.4, input paths=58.5, fri siblings=8.4, fri salts=1.2, fri paths=20.6, out-of-domain values=8.8, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  one-mask         112.3 KB  rounds=[4, 3] L=256 cap=0 avg=13.1s t8=5.3-12.3s mem=3.55GiB  trace rows=9.7, lookup rows=1.2, quotient+R rows=5.6, salts=1.9, input paths=48.1, fri siblings=13.6, fri salts=1.2, fri paths=21.2, out-of-domain values=4.4, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  lean              91.2 KB  rounds=[4, 3] L=128 cap=0 avg=13.5s t8=5.6-11.5s mem=3.08GiB  trace rows=8.1, lookup rows=1.0, quotient+R rows=2.1, salts=1.6, input paths=41.0, fri siblings=11.4, fri salts=1.0, fri paths=18.2, out-of-domain values=3.9, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  lean-next         90.4 KB  rounds=[4, 3] L=128 cap=0 avg=13.5s t8=5.6-11.5s mem=3.08GiB  trace rows=8.1, lookup rows=1.0, quotient+R rows=2.1, salts=1.6, input paths=41.0, fri siblings=11.4, fri salts=1.0, fri paths=18.2, out-of-domain values=3.1, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0

keccak-air-reshaped @ 100
  baseline         108.8 KB  rounds=[4, 3] L=128 cap=0 avg=12.7s t8=5.2-11.7s mem=3.19GiB  random rows=0.9, trace rows=14.1, lookup rows=1.3, quotient rows=7.0, salts=4.8, input paths=44.2, fri siblings=9.7, fri salts=0.9, fri paths=14.3, out-of-domain values=8.8, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  salt-per-leaf    105.7 KB  rounds=[4, 3] L=128 cap=0 avg=12.7s t8=5.2-11.7s mem=3.19GiB  random rows=0.9, trace rows=14.1, lookup rows=1.3, quotient rows=7.0, salts=1.8, input paths=44.2, fri siblings=9.7, fri salts=0.9, fri paths=14.3, out-of-domain values=8.8, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  one-mask          84.3 KB  rounds=[4, 3] L=256 cap=0 avg=13.5s t8=5.5-12.5s mem=3.55GiB  trace rows=6.9, lookup rows=0.9, quotient+R rows=4.0, salts=1.3, input paths=35.2, fri siblings=9.7, fri salts=0.9, fri paths=15.7, out-of-domain values=4.4, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  lean              69.8 KB  rounds=[4, 3] L=128 cap=0 avg=13.5s t8=5.6-11.5s mem=3.08GiB  trace rows=5.9, lookup rows=0.8, quotient+R rows=1.5, salts=1.1, input paths=30.8, fri siblings=8.4, fri salts=0.8, fri paths=13.9, out-of-domain values=3.9, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  lean-next         69.0 KB  rounds=[4, 3] L=128 cap=0 avg=13.5s t8=5.6-11.5s mem=3.08GiB  trace rows=5.9, lookup rows=0.8, quotient+R rows=1.5, salts=1.1, input paths=30.8, fri siblings=8.4, fri salts=0.8, fri paths=13.9, out-of-domain values=3.1, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  baseline-d25      96.0 KB  rounds=[4, 3] L=128 cap=0 avg=12.7s t8=5.2-11.7s mem=3.19GiB  random rows=0.9, trace rows=14.1, lookup rows=1.3, quotient rows=7.0, salts=4.8, input paths=34.5, fri siblings=9.7, fri salts=0.9, fri paths=11.2, out-of-domain values=8.8, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  lean-d25          60.0 KB  rounds=[4, 3] L=128 cap=0 avg=13.5s t8=5.6-11.5s mem=3.08GiB  trace rows=5.9, lookup rows=0.8, quotient+R rows=1.5, salts=1.1, input paths=24.1, fri siblings=8.4, fri salts=0.8, fri paths=10.8, out-of-domain values=3.9, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0

zisk-narrow @ 128
  baseline         155.8 KB  rounds=[3, 3] L=256 cap=0 avg=14.6s t8=5.9-13.8s mem=3.81GiB  random rows=1.2, trace rows=27.9, lookup rows=1.9, quotient rows=9.9, salts=6.8, input paths=60.2, fri siblings=8.7, fri salts=1.2, fri paths=21.2, out-of-domain values=11.4, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  salt-per-leaf    151.2 KB  rounds=[4, 3] L=256 cap=0 avg=12.9s t8=5.3-10.8s mem=2.77GiB  random rows=1.4, trace rows=16.1, lookup rows=2.1, quotient rows=11.2, salts=2.8, input paths=67.2, fri siblings=15.4, fri salts=1.4, fri paths=21.3, out-of-domain values=7.0, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  one-mask         124.3 KB  rounds=[3, 3] L=256 cap=0 avg=14.4s t8=5.9-12.4s mem=3.12GiB  trace rows=26.4, lookup rows=1.2, quotient+R rows=5.4, salts=1.8, input paths=43.9, fri siblings=8.4, fri salts=1.2, fri paths=20.6, out-of-domain values=10.1, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  lean              99.0 KB  rounds=[3, 3] L=256 cap=0 avg=13.7s t8=5.6-12.9s mem=3.71GiB  trace rows=12.0, lookup rows=1.1, quotient+R rows=2.2, salts=1.6, input paths=42.5, fri siblings=7.6, fri salts=1.1, fri paths=20.5, out-of-domain values=5.2, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  lean-next         97.9 KB  rounds=[3, 3] L=256 cap=0 avg=13.7s t8=5.6-12.9s mem=3.71GiB  trace rows=12.0, lookup rows=1.1, quotient+R rows=2.2, salts=1.6, input paths=42.5, fri siblings=7.6, fri salts=1.1, fri paths=20.5, out-of-domain values=4.1, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0

zisk-narrow @ 100
  baseline         117.1 KB  rounds=[4, 3] L=128 cap=0 avg=15.0s t8=6.1-13.9s mem=3.80GiB  random rows=0.9, trace rows=19.8, lookup rows=1.3, quotient rows=7.0, salts=4.8, input paths=44.2, fri siblings=9.7, fri salts=0.9, fri paths=14.3, out-of-domain values=11.4, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  salt-per-leaf    113.9 KB  rounds=[4, 3] L=256 cap=0 avg=12.9s t8=5.3-10.8s mem=2.77GiB  random rows=1.0, trace rows=11.5, lookup rows=1.5, quotient rows=8.0, salts=2.0, input paths=49.6, fri siblings=11.0, fri salts=1.0, fri paths=16.0, out-of-domain values=7.0, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  one-mask          93.7 KB  rounds=[4, 4] L=256 cap=0 avg=13.6s t8=5.6-11.6s mem=3.12GiB  trace rows=5.5, lookup rows=1.0, quotient+R rows=4.5, salts=1.5, input paths=39.6, fri siblings=15.0, fri salts=1.0, fri paths=16.8, out-of-domain values=3.5, commitments=0.2, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  lean              76.7 KB  rounds=[4, 3] L=128 cap=0 avg=13.6s t8=5.5-12.8s mem=3.68GiB  trace rows=8.8, lookup rows=0.8, quotient+R rows=1.6, salts=1.2, input paths=32.3, fri siblings=8.8, fri salts=0.8, fri paths=14.5, out-of-domain values=5.2, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  lean-next         75.6 KB  rounds=[4, 3] L=128 cap=0 avg=13.6s t8=5.5-12.8s mem=3.68GiB  trace rows=8.8, lookup rows=0.8, quotient+R rows=1.6, salts=1.2, input paths=32.3, fri siblings=8.8, fri salts=0.8, fri paths=14.5, out-of-domain values=4.1, commitments=0.2, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0
  baseline-d25     103.0 KB  rounds=[4, 3] L=256 cap=0 avg=12.9s t8=5.3-10.8s mem=2.77GiB  random rows=1.0, trace rows=11.5, lookup rows=1.5, quotient rows=8.0, salts=5.5, input paths=38.7, fri siblings=11.0, fri salts=1.0, fri paths=12.5, out-of-domain values=7.0, commitments=0.1, final polynomial=5.1, proof-of-work witnesses=0.0, degree bits=0.0
  lean-d25          66.5 KB  rounds=[4, 3] L=128 cap=0 avg=13.6s t8=5.5-12.8s mem=3.68GiB  trace rows=8.8, lookup rows=0.8, quotient+R rows=1.6, salts=1.2, input paths=25.2, fri siblings=8.8, fri salts=0.8, fri paths=11.3, out-of-domain values=5.2, commitments=0.1, final polynomial=2.6, proof-of-work witnesses=0.0, degree bits=0.0

### Cheapest gas within 15 s on an average device

  state-floor          128 baseline       avg 13.2s  118.8 KB  kernels-withdrawal 6.32-6.38M  scaled 9.16-9.43M floor 4.76M
  state-floor          128 salt-per-leaf  avg 13.2s  117.0 KB  kernels-withdrawal 6.29-6.35M  scaled 9.04-9.31M floor 4.69M
  state-floor          128 one-mask       avg 13.8s  104.1 KB  kernels-withdrawal 5.36-5.43M  scaled 8.20-8.45M floor 4.17M
  state-floor          128 lean           avg 12.3s   85.5 KB  kernels-withdrawal 4.65-4.71M  scaled 6.99-7.21M floor 3.43M
  state-floor          128 lean-next      avg 13.5s   81.2 KB  kernels-withdrawal 4.57-4.64M  scaled 6.71-6.92M floor 3.26M
  state-floor          100 baseline       avg 11.4s   90.3 KB  kernels-withdrawal 5.13-5.20M  scaled 7.31-7.53M floor 3.62M
  state-floor          100 salt-per-leaf  avg 11.4s   89.0 KB  kernels-withdrawal 5.11-5.17M  scaled 7.22-7.44M floor 3.57M
  state-floor          100 one-mask       avg 12.0s   79.1 KB  kernels-withdrawal 4.40-4.46M  scaled 6.57-6.78M floor 3.17M
  state-floor          100 lean           avg 12.3s   64.6 KB  kernels-withdrawal 3.85-3.91M  scaled 5.63-5.81M floor 2.60M
  state-floor          100 lean-next      avg 14.0s   59.8 KB  kernels-withdrawal 3.75-3.81M  scaled 5.32-5.49M floor 2.41M
  state-floor          100 baseline-d25   avg 11.6s   85.2 KB  kernels-withdrawal 4.88-4.95M  scaled 6.97-7.19M floor 3.42M
  state-floor          100 lean-d25       avg 12.5s   62.6 KB  kernels-withdrawal 3.68-3.74M  scaled 5.50-5.68M floor 2.52M
  keccak-air-reshaped  128 baseline       avg 11.9s  178.2 KB  kernels-withdrawal 8.98-9.04M  scaled 13.02-13.40M floor 7.13M
  keccak-air-reshaped  128 salt-per-leaf  avg 11.9s  173.3 KB  kernels-withdrawal 8.89-8.95M  scaled 12.70-13.07M floor 6.93M
  keccak-air-reshaped  128 one-mask       avg 12.8s  155.0 KB  kernels-withdrawal 7.16-7.22M  scaled 11.51-11.85M floor 6.20M
  keccak-air-reshaped  128 lean           avg 10.9s  112.4 KB  kernels-withdrawal 5.95-6.01M  scaled 8.74-9.00M floor 4.50M
  keccak-air-reshaped  128 lean-next      avg 13.6s  102.5 KB  kernels-withdrawal 5.76-5.82M  scaled 8.10-8.35M floor 4.11M
  keccak-air-reshaped  100 baseline       avg 11.9s  133.0 KB  kernels-withdrawal 7.06-7.12M  scaled 10.08-10.38M floor 5.32M
  keccak-air-reshaped  100 salt-per-leaf  avg 11.9s  129.5 KB  kernels-withdrawal 6.99-7.05M  scaled 9.85-10.14M floor 5.18M
  keccak-air-reshaped  100 one-mask       avg 12.7s  102.6 KB  kernels-withdrawal 5.67-5.73M  scaled 8.11-8.35M floor 4.11M
  keccak-air-reshaped  100 lean           avg  9.1s   85.4 KB  kernels-withdrawal 4.86-4.92M  scaled 6.98-7.20M floor 3.43M
  keccak-air-reshaped  100 lean-next      avg 13.6s   77.9 KB  kernels-withdrawal 4.74-4.80M  scaled 6.50-6.70M floor 3.13M
  keccak-air-reshaped  100 baseline-d25   avg 11.9s  113.1 KB  kernels-withdrawal 6.74-6.80M  scaled 8.79-9.05M floor 4.53M
  keccak-air-reshaped  100 lean-d25       avg  9.3s   80.2 KB  kernels-withdrawal 4.60-4.67M  scaled 6.65-6.86M floor 3.22M
  zisk-narrow          128 baseline       avg 13.0s  183.9 KB  kernels-withdrawal 9.75-9.81M  scaled 13.39-13.78M floor 7.36M
  zisk-narrow          128 salt-per-leaf  avg 13.0s  179.0 KB  kernels-withdrawal 9.66-9.72M  scaled 13.07-13.45M floor 7.16M
  zisk-narrow          128 one-mask       avg 13.9s  157.8 KB  kernels-withdrawal 7.54-7.61M  scaled 11.69-12.04M floor 6.31M
  zisk-narrow          128 lean           avg 12.0s  114.9 KB  kernels-withdrawal 6.29-6.36M  scaled 8.90-9.17M floor 4.60M
  zisk-narrow          128 lean-next      avg 12.0s  114.4 KB  kernels-withdrawal 6.09-6.16M  scaled 8.87-9.14M floor 4.58M
  zisk-narrow          100 baseline       avg 11.2s  155.9 KB  kernels-withdrawal 7.61-7.68M  scaled 11.57-11.91M floor 6.24M
  zisk-narrow          100 salt-per-leaf  avg 11.2s  151.7 KB  kernels-withdrawal 7.54-7.60M  scaled 11.30-11.63M floor 6.07M
  zisk-narrow          100 one-mask       avg 13.8s  104.9 KB  kernels-withdrawal 5.96-6.03M  scaled 8.25-8.50M floor 4.20M
  zisk-narrow          100 lean           avg 10.2s   87.4 KB  kernels-withdrawal 5.13-5.19M  scaled 7.12-7.34M floor 3.51M
  zisk-narrow          100 lean-next      avg 10.2s   86.9 KB  kernels-withdrawal 4.97-5.04M  scaled 7.08-7.30M floor 3.49M
  zisk-narrow          100 baseline-d25   avg 11.2s  132.4 KB  kernels-withdrawal 7.24-7.30M  scaled 10.04-10.34M floor 5.30M
  zisk-narrow          100 lean-d25       avg 10.4s   82.3 KB  kernels-withdrawal 4.87-4.94M  scaled 6.78-6.99M floor 3.30M

### Cheapest gas within 10 s on an average device

  state-floor          128 baseline       avg  9.6s  158.1 KB  kernels-withdrawal 6.75-6.82M  scaled 11.71-12.06M floor 6.33M
  state-floor          128 salt-per-leaf  avg  9.6s  156.0 KB  kernels-withdrawal 6.71-6.78M  scaled 11.57-11.91M floor 6.24M
  state-floor          128 one-mask       avg  8.3s  114.7 KB  kernels-withdrawal 5.74-5.80M  scaled 8.89-9.16M floor 4.59M
  state-floor          128 lean           avg  9.7s   82.7 KB  kernels-withdrawal 4.86-4.93M  scaled 6.81-7.02M floor 3.32M
  state-floor          128 lean-next      avg  9.7s   82.2 KB  kernels-withdrawal 4.71-4.77M  scaled 6.78-6.99M floor 3.30M
  state-floor          100 baseline       avg  9.9s  105.5 KB  kernels-withdrawal 5.39-5.46M  scaled 8.29-8.55M floor 4.23M
  state-floor          100 salt-per-leaf  avg  9.9s  104.0 KB  kernels-withdrawal 5.36-5.43M  scaled 8.19-8.44M floor 4.17M
  state-floor          100 one-mask       avg  8.6s   73.4 KB  kernels-withdrawal 4.60-4.66M  scaled 6.21-6.40M floor 2.95M
  state-floor          100 lean           avg  9.7s   62.8 KB  kernels-withdrawal 4.04-4.10M  scaled 5.52-5.69M floor 2.53M
  state-floor          100 lean-next      avg  9.7s   62.3 KB  kernels-withdrawal 3.92-3.98M  scaled 5.49-5.66M floor 2.51M
  state-floor          100 baseline-d25   avg 10.0s   99.0 KB  kernels-withdrawal 5.08-5.15M  scaled 7.87-8.11M floor 3.97M
  state-floor          100 lean-d25       avg  9.7s   53.2 KB  kernels-withdrawal 3.88-3.95M  scaled 4.89-5.05M floor 2.14M
  keccak-air-reshaped  128 baseline       avg  9.7s  182.6 KB  kernels-withdrawal 9.17-9.23M  scaled 13.30-13.69M floor 7.30M
  keccak-air-reshaped  128 salt-per-leaf  avg  9.7s  177.6 KB  kernels-withdrawal 9.08-9.14M  scaled 12.98-13.36M floor 7.10M
  keccak-air-reshaped  128 one-mask       avg  9.6s  146.8 KB  kernels-withdrawal 7.79-7.85M  scaled 10.97-11.30M floor 5.87M
  keccak-air-reshaped  128 lean           avg  8.8s  131.0 KB  kernels-withdrawal 6.09-6.15M  scaled 9.95-10.25M floor 5.24M
  keccak-air-reshaped  128 lean-next      avg  8.8s  130.6 KB  kernels-withdrawal 5.95-6.01M  scaled 9.92-10.22M floor 5.23M
  keccak-air-reshaped  100 baseline       avg  9.6s  142.1 KB  kernels-withdrawal 7.44-7.51M  scaled 10.67-10.99M floor 5.69M
  keccak-air-reshaped  100 salt-per-leaf  avg  8.8s  153.5 KB  kernels-withdrawal 7.36-7.43M  scaled 11.41-11.75M floor 6.14M
  keccak-air-reshaped  100 one-mask       avg  9.6s  109.8 KB  kernels-withdrawal 6.18-6.24M  scaled 8.57-8.83M floor 4.40M
  keccak-air-reshaped  100 lean           avg  9.1s   85.4 KB  kernels-withdrawal 4.86-4.92M  scaled 6.98-7.20M floor 3.43M
  keccak-air-reshaped  100 lean-next      avg  9.1s   85.0 KB  kernels-withdrawal 4.75-4.82M  scaled 6.96-7.17M floor 3.41M
  keccak-air-reshaped  100 baseline-d25   avg  8.8s  133.6 KB  kernels-withdrawal 7.06-7.12M  scaled 10.12-10.42M floor 5.35M
  keccak-air-reshaped  100 lean-d25       avg  9.3s   80.2 KB  kernels-withdrawal 4.60-4.67M  scaled 6.65-6.86M floor 3.22M
  zisk-narrow          128 baseline       avg  9.0s  213.5 KB  kernels-withdrawal 9.95-10.02M  scaled 15.31-15.75M floor 8.53M
  zisk-narrow          128 salt-per-leaf  avg  9.0s  207.5 KB  kernels-withdrawal 9.84-9.91M  scaled 14.92-15.35M floor 8.29M
  zisk-narrow          128 one-mask       avg  7.1s  172.0 KB  kernels-withdrawal 8.37-8.43M  scaled 12.62-12.99M floor 6.88M
  zisk-narrow          128 lean           avg  9.9s  133.6 KB  kernels-withdrawal 6.44-6.50M  scaled 10.12-10.42M floor 5.35M
  zisk-narrow          128 lean-next      avg  9.9s  133.1 KB  kernels-withdrawal 6.23-6.29M  scaled 10.08-10.39M floor 5.33M
  zisk-narrow          100 baseline       avg  9.4s  160.4 KB  kernels-withdrawal 7.79-7.86M  scaled 11.86-12.21M floor 6.42M
  zisk-narrow          100 salt-per-leaf  avg  9.4s  156.1 KB  kernels-withdrawal 7.71-7.78M  scaled 11.58-11.92M floor 6.25M
  zisk-narrow          100 one-mask       avg  8.8s  128.6 KB  kernels-withdrawal 6.58-6.64M  scaled 9.79-10.09M floor 5.15M
  zisk-narrow          100 lean           avg  9.7s   90.9 KB  kernels-withdrawal 5.27-5.34M  scaled 7.34-7.57M floor 3.65M
  zisk-narrow          100 lean-next      avg  9.7s   90.4 KB  kernels-withdrawal 5.11-5.18M  scaled 7.31-7.53M floor 3.62M
  zisk-narrow          100 baseline-d25   avg  9.4s  136.2 KB  kernels-withdrawal 7.41-7.47M  scaled 10.29-10.59M floor 5.45M
  zisk-narrow          100 lean-d25       avg  9.8s   85.5 KB  kernels-withdrawal 5.01-5.07M  scaled 6.99-7.21M floor 3.43M

### Cheapest gas within 10 s optimistic, M3 Max

  state-floor          128 baseline       avg 20.2s  115.3 KB  kernels-withdrawal 6.17-6.24M  scaled 8.93-9.20M floor 4.62M
  state-floor          128 salt-per-leaf  avg 20.2s  113.6 KB  kernels-withdrawal 6.14-6.20M  scaled 8.82-9.08M floor 4.55M
  state-floor          128 one-mask       avg 20.7s  101.0 KB  kernels-withdrawal 5.24-5.31M  scaled 8.00-8.25M floor 4.05M
  state-floor          128 lean           avg 22.7s   78.7 KB  kernels-withdrawal 4.60-4.66M  scaled 6.55-6.75M floor 3.16M
  state-floor          128 lean-next      avg 22.7s   78.2 KB  kernels-withdrawal 4.46-4.52M  scaled 6.52-6.72M floor 3.14M
  state-floor          100 baseline       avg 20.2s   86.7 KB  kernels-withdrawal 4.99-5.05M  scaled 7.07-7.29M floor 3.48M
  state-floor          100 salt-per-leaf  avg 20.2s   85.4 KB  kernels-withdrawal 4.96-5.03M  scaled 6.99-7.20M floor 3.43M
  state-floor          100 one-mask       avg 20.7s   75.9 KB  kernels-withdrawal 4.27-4.34M  scaled 6.37-6.57M floor 3.05M
  state-floor          100 lean           avg 12.3s   64.6 KB  kernels-withdrawal 3.85-3.91M  scaled 5.63-5.81M floor 2.60M
  state-floor          100 lean-next      avg 14.0s   59.8 KB  kernels-withdrawal 3.75-3.81M  scaled 5.32-5.49M floor 2.41M
  state-floor          100 baseline-d25   avg 20.3s   81.8 KB  kernels-withdrawal 4.74-4.81M  scaled 6.75-6.96M floor 3.28M
  state-floor          100 lean-d25       avg 12.5s   62.6 KB  kernels-withdrawal 3.68-3.74M  scaled 5.50-5.68M floor 2.52M
  keccak-air-reshaped  128 baseline       avg 18.9s  173.7 KB  kernels-withdrawal 8.79-8.85M  scaled 12.73-13.10M floor 6.95M
  keccak-air-reshaped  128 salt-per-leaf  avg 18.9s  169.0 KB  kernels-withdrawal 8.70-8.76M  scaled 12.42-12.78M floor 6.76M
  keccak-air-reshaped  128 one-mask       avg 22.3s  118.5 KB  kernels-withdrawal 6.98-7.05M  scaled 9.14-9.41M floor 4.75M
  keccak-air-reshaped  128 lean           avg 17.8s  109.0 KB  kernels-withdrawal 5.81-5.88M  scaled 8.52-8.78M floor 4.37M
  keccak-air-reshaped  128 lean-next      avg 17.8s  108.6 KB  kernels-withdrawal 5.68-5.75M  scaled 8.50-8.75M floor 4.35M
  keccak-air-reshaped  100 baseline       avg 11.9s  133.0 KB  kernels-withdrawal 7.06-7.12M  scaled 10.08-10.38M floor 5.32M
  keccak-air-reshaped  100 salt-per-leaf  avg 11.9s  129.5 KB  kernels-withdrawal 6.99-7.05M  scaled 9.85-10.14M floor 5.18M
  keccak-air-reshaped  100 one-mask       avg 22.3s   89.4 KB  kernels-withdrawal 5.63-5.69M  scaled 7.24-7.47M floor 3.58M
  keccak-air-reshaped  100 lean           avg 17.8s   81.9 KB  kernels-withdrawal 4.72-4.78M  scaled 6.76-6.97M floor 3.29M
  keccak-air-reshaped  100 lean-next      avg 17.8s   81.6 KB  kernels-withdrawal 4.62-4.68M  scaled 6.74-6.95M floor 3.27M
  keccak-air-reshaped  100 baseline-d25   avg 17.6s  126.0 KB  kernels-withdrawal 6.73-6.80M  scaled 9.62-9.91M floor 5.04M
  keccak-air-reshaped  100 lean-d25       avg 18.0s   77.0 KB  kernels-withdrawal 4.48-4.54M  scaled 6.44-6.64M floor 3.09M
  zisk-narrow          128 baseline       avg 20.0s  179.4 KB  kernels-withdrawal 9.54-9.61M  scaled 13.09-13.48M floor 7.17M
  zisk-narrow          128 salt-per-leaf  avg 20.0s  174.6 KB  kernels-withdrawal 9.45-9.52M  scaled 12.78-13.16M floor 6.98M
  zisk-narrow          128 one-mask       avg 20.9s  153.9 KB  kernels-withdrawal 7.39-7.45M  scaled 11.44-11.77M floor 6.16M
  zisk-narrow          128 lean           avg 19.0s  111.5 KB  kernels-withdrawal 6.15-6.21M  scaled 8.68-8.95M floor 4.47M
  zisk-narrow          128 lean-next      avg 19.0s  111.0 KB  kernels-withdrawal 5.95-6.02M  scaled 8.65-8.91M floor 4.45M
  zisk-narrow          100 baseline       avg 18.1s  151.4 KB  kernels-withdrawal 7.43-7.49M  scaled 11.28-11.61M floor 6.06M
  zisk-narrow          100 salt-per-leaf  avg 18.1s  147.3 KB  kernels-withdrawal 7.36-7.42M  scaled 11.01-11.34M floor 5.90M
  zisk-narrow          100 one-mask       avg 13.8s  104.9 KB  kernels-withdrawal 5.96-6.03M  scaled 8.25-8.50M floor 4.20M
  zisk-narrow          100 lean           avg 19.0s   83.9 KB  kernels-withdrawal 4.98-5.04M  scaled 6.89-7.10M floor 3.37M
  zisk-narrow          100 lean-next      avg 19.0s   83.4 KB  kernels-withdrawal 4.83-4.90M  scaled 6.85-7.07M floor 3.35M
  zisk-narrow          100 baseline-d25   avg 18.1s  128.5 KB  kernels-withdrawal 7.07-7.13M  scaled 9.79-10.08M floor 5.14M
  zisk-narrow          100 lean-d25       avg 19.1s   79.0 KB  kernels-withdrawal 4.74-4.80M  scaled 6.57-6.78M floor 3.17M
