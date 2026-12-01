# Sustained synthetic fuzzer study

Exploratory development results; no model promotion. Contextual training targets and annotation-presence evaluation are distinct tasks.

| Profile | Training hours | Attempts | Accepted | Layer | Recall before → after | Specificity before → after |
|---|---:|---:|---:|---|---|---|
| efficient | 2.000 | 399 | 317 | semantic | 59.85% → 58.33% | 25.63% → 28.15% |
| efficient | 2.000 | 399 | 317 | pipeline | 89.39% → 89.39% | 25.21% → 27.31% |
| balanced | 2.000 | 385 | 340 | semantic | 64.02% → 39.02% | 25.21% → 39.50% |
| balanced | 2.000 | 385 | 340 | pipeline | 93.56% → 87.50% | 22.27% → 36.55% |
| quality | 2.000 | 436 | 1 | semantic | 71.97% → 71.97% | 20.17% → 20.17% |
| quality | 2.000 | 436 | 1 | pipeline | 91.29% → 91.29% | 18.91% → 18.91% |

All rejected attempts and deterioration remain in summary.json. Its checkpoint records include paired group bootstrap intervals. Repeated checkpoints reuse 502 endpoint rows in 465 source groups; they do not increase the independent sample size.

Exploratory development comparisons; no old-sampler control or model promotion.
Contextual synthetic labels are provisional and differ from annotation-presence endpoint targets.
Repeated rounds reuse a finite synthetic pool; exposures are correlated.
