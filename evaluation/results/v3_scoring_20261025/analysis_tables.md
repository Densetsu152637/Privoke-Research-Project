Notation: a pair `A>B` is B minus A (reference A, candidate B); deltas in percentage points; intervals are 95 % grouped paired percentile bootstrap.

### Registered primary and guards

| Hypothesis | n | rate ref -> K (%) | delta pt [95 % CI] | gained / lost | margin (pt) | Wald lower (row / cluster) | verdict |
|---|---|---|---|---|---|---|---|
| H7 union recall K - O, F4, positive | 8646 | 84.05 -> 83.00 | -1.05 [-1.70, -0.41] | 342 / 433 | -1.0 | -1.68 / -1.70 | **inconclusive** |
| H8 union recall K - O, F4, block | 8646 | 50.71 -> 50.72 | +0.01 [-0.33, +0.35] | 104 / 103 | -0.5 | -0.31 / -0.33 | **pass** |
| G1 union specificity K - O, S1 (F1 clean) | 6446 | 85.23 -> 88.47 | +3.24 [+2.53, +3.98] | 385 / 176 | -1.0 | +2.53 / +2.51 | **pass** |
| G2 union specificity K - N, S1 (F1 clean) | 6446 | 88.55 -> 88.47 | -0.08 [-0.15, -0.02] | 0 / 5 | -2.0 | -0.15 / -0.15 | **pass** |

### Context cells on F4 (union unless stated)

| Cell | n | rate base -> cand (%) | delta pt [95 % CI] | gained / lost | exact McNemar p |
|---|---|---|---|---|---|
| K all minus O union positive NI margin 1pt descriptive | 8646 | 84.05 -> 83.00 | -1.05 [-1.70, -0.41] | 342 / 433 | 0.00121 |
| K minus N regex positive | 8646 | 71.33 -> 72.37 | +1.04 [+0.83, +1.26] | 90 / 0 | 1.62e-27 |
| K minus N union block | 8646 | 49.16 -> 50.72 | +1.56 [+1.29, +1.84] | 135 / 0 | 4.59e-41 |
| K minus N union positive | 8646 | 82.20 -> 83.00 | +0.80 [+0.62, +0.99] | 69 / 0 | 3.39e-21 |
| K minus O ner positive | 8646 | 34.70 -> 30.12 | -4.58 [-5.67, -3.53] | 903 / 1299 | 3.17e-17 |
| K minus O regex positive | 8646 | 73.63 -> 72.37 | -1.26 [-1.58, -0.94] | 48 / 157 | 1.04e-14 |
| N minus O union block | 8646 | 50.71 -> 49.16 | -1.55 [-1.82, -1.30] | 0 / 134 | 9.18e-41 |
| N minus O union positive | 8646 | 84.05 -> 82.20 | -1.85 [-2.50, -1.21] | 308 / 468 | 1.02e-08 |

### Per-source (F4; descriptive)

| Source | rows | clusters | H7 K-O | H8 K-O | H7 N-O | H7 K-N | regex K-N | whole interval below -1.0 | rule |
|---|---|---|---|---|---|---|---|---|---|
| Gretel | 2863 | 1616 | +0.52 [-0.28, +1.33] (77/62) | +1.47 [+0.81, +2.13] (68/26) | -0.87 [-1.69, -0.07] (60/85) | +1.40 [+0.98, +1.85] (40/0) | +1.57 [+1.13, +2.05] (45/0) | False | reportable |
| Nemotron-PII | 682 | 245 | -0.73 [-2.97, +1.49] (25/30) | +2.05 [+0.44, +3.74] (21/7) | -2.35 [-4.60, -0.15] (17/33) | +1.61 [+0.72, +2.69] (11/0) | +2.49 [+1.32, +3.78] (17/0) | False | reported only (fewer than 700 rows) |
| Privy | 2151 | 2071 | -8.00 [-9.57, -6.41] (69/241) | -1.12 [-1.58, -0.70] (0/24) | -8.04 [-9.63, -6.45] (68/241) | +0.05 [+0.00, +0.14] (1/0) | +0.05 [+0.00, +0.14] (1/0) | True | reportable |
| ai4privacy | 2950 | 1813 | +2.41 [+1.32, +3.56] (171/100) | -1.05 [-1.60, -0.52] (15/46) | +1.83 [+0.72, +2.97] (163/109) | +0.58 [+0.31, +0.86] (17/0) | +0.92 [+0.58, +1.28] (27/0) | False | reportable |

### Source-standardised union recall (F4; stratified cluster bootstrap)

| Pair | weights | delta pt [95 % CI] |
|---|---|---|
| N>K | F1_positive_mix [0.3374, 0.3325, 0.1687, 0.1614] | +0.94 [+0.71, +1.19] |
| N>K | equal [0.25, 0.25, 0.25, 0.25] | +0.91 [+0.64, +1.21] |
| O>K | F1_positive_mix [0.3374, 0.3325, 0.1687, 0.1614] | -0.43 [-1.06, +0.24] |
| O>K | equal [0.25, 0.25, 0.25, 0.25] | -1.45 [-2.23, -0.67] |
| O>N | F1_positive_mix [0.3374, 0.3325, 0.1687, 0.1614] | -1.37 [-2.01, -0.71] |
| O>N | equal [0.25, 0.25, 0.25, 0.25] | -2.36 [-3.12, -1.58] |

### H9 second look (S1 = F1 clean, specificity)

| Pair | layer | rule | n | spec base -> cand (%) | delta pt [95 % CI] | gained / lost | p |
|---|---|---|---|---|---|---|---|
| O>K | regex | positive | 6446 | 90.68 -> 92.35 | +1.68 [+1.34, +2.03] | 114 / 6 | 5.8e-27 |
| O>K | regex | warn_or_block | 6446 | 93.97 -> 95.64 | +1.68 [+1.33, +2.04] | 114 / 6 | 5.8e-27 |
| O>K | regex | block | 6446 | 97.05 -> 97.81 | +0.76 [+0.54, +1.00] | 49 / 0 | 3.55e-15 |
| O>K | union | positive | 6446 | 85.23 -> 88.47 | +3.24 [+2.53, +3.98] | 385 / 176 | 6.31e-19 |
| O>K | union | warn_or_block | 6446 | 89.96 -> 92.01 | +2.05 [+1.38, +2.74] | 305 / 173 | 1.65e-09 |
| O>K | union | block | 6446 | 97.05 -> 97.81 | +0.76 [+0.54, +1.00] | 49 / 0 | 3.55e-15 |
| N>K | regex | positive | 6446 | 92.43 -> 92.35 | -0.08 [-0.15, -0.02] | 0 / 5 | 0.0625 |
| N>K | regex | warn_or_block | 6446 | 95.72 -> 95.64 | -0.08 [-0.15, -0.02] | 0 / 5 | 0.0625 |
| N>K | regex | block | 6446 | 97.81 -> 97.81 | +0.00 [+0.00, +0.00] | 0 / 0 | 1 |
| N>K | union | positive | 6446 | 88.55 -> 88.47 | -0.08 [-0.15, -0.02] | 0 / 5 | 0.0625 |
| N>K | union | warn_or_block | 6446 | 92.09 -> 92.01 | -0.08 [-0.15, -0.02] | 0 / 5 | 0.0625 |
| N>K | union | block | 6446 | 97.81 -> 97.81 | +0.00 [+0.00, +0.00] | 0 / 0 | 1 |
| O>N | regex | positive | 6446 | 90.68 -> 92.43 | +1.75 [+1.42, +2.11] | 114 / 1 | 5.59e-33 |
| O>N | regex | warn_or_block | 6446 | 93.97 -> 95.72 | +1.75 [+1.42, +2.11] | 114 / 1 | 5.59e-33 |
| O>N | regex | block | 6446 | 97.05 -> 97.81 | +0.76 [+0.54, +1.00] | 49 / 0 | 3.55e-15 |
| O>N | union | positive | 6446 | 85.23 -> 88.55 | +3.32 [+2.61, +4.05] | 385 / 171 | 5.77e-20 |
| O>N | union | warn_or_block | 6446 | 89.96 -> 92.09 | +2.13 [+1.45, +2.81] | 305 / 168 | 3.04e-10 |
| O>N | union | block | 6446 | 97.05 -> 97.81 | +0.76 [+0.54, +1.00] | 49 / 0 | 3.55e-15 |

## Promotion (registration section 6)

- **K**: not promoted (criterion 1 or 2 not met; the pre-registered conclusion is the trade-off); criteria {'1_H7_pass': False, '2_H8_pass': True, '3_G1_and_G2_hold': True, '6_historical_synthetic_context': True}
