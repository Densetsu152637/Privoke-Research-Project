## Hypothesis results (detector-layer; deltas in percentage points, 95 % grouped paired bootstrap, 10,000 replicates)

| Hypothesis | Estimate [95 % CI] (pt) | Test | Verdict |
|---|---|---|---|
| H1 regex specificity N - O, F1 clean | 1.75 [1.42, 2.11] | McNemar p=0.0000; gains 114, losses 1 | pass |
| H1b F2 benign | - | - | not evaluated: F2 is unlabelled; human adjudication pending (pre-registration section 11) |
| H2 union recall N - O, F1 positives (NI, margin 1 pt) | -1.37 [-1.95, -0.79] | lower bound -1.95 vs -1.00; Wald lower (row) -1.93, (cluster) -1.95 | fail |
| H2b union specificity N - O, F1 clean (NI, margin 1 pt) | 3.32 [2.60, 4.07] | lower bound 2.60 vs -1.00 | pass (F2 part pending) |
| exploratory: union specificity superiority N - O, F1 | 3.32 [2.60, 4.07] | McNemar p=0.0000 | exploratory |
| N+lg H3a union specificity, F1 clean (vs N) | 1.71 [1.17, 2.24] | McNemar p=0.0000, Holm p=0.0000 | pass |
| N+lg H3b NER-only specificity, F1 clean (vs N) | 1.60 [1.01, 2.20] | McNemar p=0.0000, Holm p=0.0000 | pass |
| N+lg H3c union recall F1 (NI) (vs N) | 1.86 [1.43, 2.30] | lower bound 1.43 vs -1.00 | pass |
| N+lg H3c union recall F3 (NI) (vs N) | 0.00 [0.00, 0.00] | lower bound 0.00 vs -1.00 | pass |
| N+trf (descriptive) H3a union specificity, F1 clean (vs N) | 3.32 [2.85, 3.80] | McNemar p=0.0000, Holm p=0.0000 | pass |
| N+trf (descriptive) H3b NER-only specificity, F1 clean (vs N) | 4.05 [3.52, 4.58] | McNemar p=0.0000, Holm p=0.0000 | pass |
| N+trf (descriptive) H3c union recall F1 (NI) (vs N) | -0.04 [-0.52, 0.43] | lower bound -0.52 vs -1.00 | pass |
| N+trf (descriptive) H3c union recall F3 (NI) (vs N) | 0.00 [0.00, 0.00] | lower bound 0.00 vs -1.00 | pass |
| H4 char coverage N - O, F1 (leak NI, 1 pt) | 2.87 [2.35, 3.40] | lower bound 2.35 vs -1.00; leak 39.33 -> 36.46 | pass |
| H4 over-masked chars per 1000 N - O, F1 (NI, 10 per 1000) | -12.749 [-16.687, -9.280] | upper bound vs +10 per 1000; 93.63 -> 80.88 | pass |
| H5a N+strip perturbed union recall - N (9538 items, 9538 rows) | 9.11 [8.37, 9.87] | gains 1114, losses 245; McNemar p=1.689e-132, Holm p=3.378e-132 | pass |
| H5b N+digits perturbed union recall - N (25673 items, 6979 rows) | 17.82 [17.28, 18.36] | gains 4618, losses 44; McNemar p=0, Holm p=0 | pass |
| H5c N+email perturbed union recall - N (3987 items, 1329 rows) | 30.90 [28.43, 33.36] | gains 1232, losses 0; McNemar p=0, Holm p=0 | pass |
| H5d N+caseless perturbed union recall - N (19701 items, 9984 rows) | 1.30 [1.05, 1.55] | gains 454, losses 198; McNemar p=4.498e-24, Holm p=4.498e-24 | pass |
| H5e N+all perturbed union recall - N (58899 items, 10000 rows) | 11.77 [11.43, 12.10] | gains 7418, losses 487; McNemar p=0, Holm p=0 | pass |
| H6 N+all clean non-inferiority (lower bounds, pt) | F1 union recall 0.00; F1 union specificity 0.00; F3 union recall 0.00 | flips F1 {'fn_to_tp': 0, 'fp_to_tn': 0, 'tn_to_fp': 0, 'tp_to_fn': 0}, F3 {'fn_to_tp': 0, 'tp_to_fn': 0} | pending (F2 cell needs adjudication) |
| H6 N+caseless clean non-inferiority (lower bounds, pt) | F1 union recall 0.00; F1 union specificity 0.00; F3 union recall 0.00 | flips F1 {'fn_to_tp': 0, 'fp_to_tn': 0, 'tn_to_fp': 0, 'tp_to_fn': 0}, F3 {'fn_to_tp': 0, 'tp_to_fn': 0} | pending (F2 cell needs adjudication) |
| H6 N+digits clean non-inferiority (lower bounds, pt) | F1 union recall 0.00; F1 union specificity 0.00; F3 union recall 0.00 | flips F1 {'fn_to_tp': 0, 'fp_to_tn': 0, 'tn_to_fp': 0, 'tp_to_fn': 0}, F3 {'fn_to_tp': 0, 'tp_to_fn': 0} | pending (F2 cell needs adjudication) |
| H6 N+email clean non-inferiority (lower bounds, pt) | F1 union recall 0.00; F1 union specificity 0.00; F3 union recall 0.00 | flips F1 {'fn_to_tp': 0, 'fp_to_tn': 0, 'tn_to_fp': 0, 'tp_to_fn': 0}, F3 {'fn_to_tp': 0, 'tp_to_fn': 0} | pending (F2 cell needs adjudication) |
| H6 N+strip clean non-inferiority (lower bounds, pt) | F1 union recall 0.00; F1 union specificity 0.00; F3 union recall 0.00 | flips F1 {'fn_to_tp': 0, 'fp_to_tn': 0, 'tn_to_fp': 0, 'tp_to_fn': 0}, F3 {'fn_to_tp': 0, 'tp_to_fn': 0} | pending (F2 cell needs adjudication) |

## Promotion verdicts

- **N**: not promoted: criterion 2 (H2/H2b)
- **N+all**: H5 and H6 (F1/F3 cells) met; conditional on the H6 F2 cell, the critic review and latency
- **N+caseless**: H5 and H6 (F1/F3 cells) met; conditional on the H6 F2 cell, the critic review and latency
- **N+digits**: H5 and H6 (F1/F3 cells) met; conditional on the H6 F2 cell, the critic review and latency
- **N+email**: H5 and H6 (F1/F3 cells) met; conditional on the H6 F2 cell, the critic review and latency
- **N+lg**: criteria 1-3 met on F1/F3; conditional on F2 (H3a'), the critic review and latency
- **N+strip**: H5 and H6 (F1/F3 cells) met; conditional on the H6 F2 cell, the critic review and latency
- **N+trf**: not eligible for promotion this round (pre-registered); estimates are descriptive
