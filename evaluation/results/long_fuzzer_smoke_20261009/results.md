# Sustained synthetic fuzzer study

Exploratory development results; no model promotion. Contextual training targets and annotation-presence evaluation are distinct tasks.

| Profile | Training hours | Attempts | Accepted | Layer | Recall before → after | Specificity before → after |
|---|---:|---:|---:|---|---|---|
| efficient | 0.010 | 2 | 2 | semantic | 59.85% → 59.85% | 25.63% → 25.63% |
| efficient | 0.010 | 2 | 2 | pipeline | 89.39% → 89.39% | 25.21% → 25.21% |
| balanced | 0.010 | 2 | 2 | semantic | 64.02% → 64.02% | 25.21% → 25.63% |
| balanced | 0.010 | 2 | 2 | pipeline | 93.56% → 93.56% | 22.27% → 22.69% |
| quality | 0.010 | 3 | 1 | semantic | 71.97% → 71.97% | 20.17% → 20.17% |
| quality | 0.010 | 3 | 1 | pipeline | 91.29% → 91.29% | 18.91% → 18.91% |

All rejected attempts and deterioration remain in summary.json. Its checkpoint records include paired group bootstrap intervals. Repeated checkpoints reuse 502 endpoint rows in 465 source groups; they do not increase the independent sample size.

Exploratory development comparisons; no old-sampler control or model promotion.
Contextual synthetic labels are provisional and differ from annotation-presence endpoint targets.
Repeated rounds reuse a finite synthetic pool; exposures are correlated.
