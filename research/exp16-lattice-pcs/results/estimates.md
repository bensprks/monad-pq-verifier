| Scheme | ZK | Tier | Proof KB | Execution, M gas | Gate value `21k + 10·tokens + exec`, M gas | Charge `21k + max(4·tokens + exec, 10·tokens)`, M gas | Gate #1 |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| Akita fp32 (q = 2^32-99, E = F_q^4) | none | opcode floor | 65.0 | 2.11 | 4.78 | 3.19 | under |
|  |  | lower-bound counts, measured kernels | 65.0 | 9.95 | 12.63 | 11.03 | kill (gas) |
|  |  | estimate (×1 / ×1.5 / ×2) | 84.6 | 31.15 / 46.72 / 62.30 | 34.63 / 50.20 / 65.78 | 32.55 / 48.13 / 63.70 | kill (bytes + gas) |
| Akita fp128 (q = 2^128 - 2^32 + 22537) | none | opcode floor | 68.9 | 11.30 | 14.13 | 12.45 | kill (gas) |
|  |  | lower-bound counts, measured kernels | 68.9 | 26.77 | 29.61 | 27.92 | kill (gas) |
|  |  | estimate (×1 / ×1.5 / ×2) | 90.6 | 53.42 / 80.14 / 106.85 | 57.14 / 83.86 / 110.57 | 54.92 / 81.64 / 108.35 | kill (bytes + gas) |
| Hachi (q = 2^32-99, E = F_q^4), Greyhound/LaBRADOR tail | none | opcode floor | 62.4 | 5.07 | 7.64 | 6.11 | kill (gas) |
|  |  | lower-bound counts, measured kernels | 62.4 | 23.58 | 26.15 | 24.62 | kill (gas) |
|  |  | estimate (×1 / ×1.5 / ×2) | 70.5 | 85.15 / 127.72 / 170.30 | 88.05 / 130.62 / 173.20 | 86.32 / 128.90 / 171.47 | kill (gas) |
| Greyhound (q ~ 2^32, d = 64), LaBRADOR | sketched only | opcode floor | 54.6 | 24.15 | 26.41 | 25.07 | kill (gas) |
|  |  | lower-bound counts, measured kernels | 54.6 | 111.27 | 113.52 | 112.19 | kill (gas) |
|  |  | estimate (×1 / ×1.5 / ×2) | 63.5 | 425.52 / 638.28 / 851.05 | 428.14 / 640.90 / 853.66 | 426.58 / 639.34 / 852.10 | kill (gas) |
| Jindo (~256-bit q), with hiding | computational | opcode floor | 323.6 | 0.16 | 13.40 | 13.24 | kill (bytes + gas) |
|  |  | lower-bound counts, measured kernels | 323.6 | 0.31 | 13.55 | 13.24 | kill (bytes + gas) |
|  |  | estimate (×1 / ×1.5 / ×2) | 1223.7 | 0.33 / 0.49 / 0.65 | 50.32 / 50.49 / 50.65 | 50.00 / 50.00 / 50.00 | kill (bytes + gas) |
| Serval (88-128-bit q) | none | opcode floor | 267.8 | 0.16 | 11.12 | 10.96 | kill (bytes + gas) |
|  |  | lower-bound counts, measured kernels | 267.8 | 0.31 | 11.27 | 10.96 | kill (bytes + gas) |
|  |  | estimate (×1 / ×1.5 / ×2) | 2034.0 | 0.33 / 0.49 / 0.65 | 83.42 / 83.58 / 83.74 | 83.09 / 83.09 / 83.09 | kill (bytes + gas) |

| Keccak PIOP field | Tier | Opened values | Field elements | KB | Constraint eval, gas | Sumchecks, gas | Total execution, gas |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 128-bit prime | opcode floor | 441 | 552 | 8.6 | 108,479 | 38,701 | 159,500 |
| 128-bit prime | lower-bound counts, measured kernels | 441 | 552 | 8.6 | 248,532 | 38,701 | 308,483 |
| 128-bit prime | estimate | 882 | 993 | 15.5 | 248,532 | 38,701 | 326,233 |
| F_{q^4}, q = 2^32-99 | opcode floor | 441 | 552 | 8.6 | 417,478 | 154,958 | 624,005 |
| F_{q^4}, q = 2^32-99 | lower-bound counts, measured kernels | 441 | 552 | 8.6 | 2,737,490 | 154,958 | 3,137,175 |
| F_{q^4}, q = 2^32-99 | estimate | 882 | 993 | 15.5 | 2,737,490 | 154,958 | 3,378,402 |
