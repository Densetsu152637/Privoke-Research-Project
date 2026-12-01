# Local-SGD fuzzer model quality

PARTIAL; no completed outcome certified

All 18 attempts start independently from exact live balanced train.2. They retain the same quota rows/objective while changing local step count or rate.

| Attempt | Strategy / objective | Rate / seed | Outcome | Pipeline recall / specificity / balanced accuracy |
| ---: | --- | --- | --- | ---: |
| 0 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 42 | accepted/scored | 89.89% / 29.21% / 59.55% |
| 1 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 42 | accepted/scored | 89.68% / 29.41% / 59.55% |
| 2 | heads / class_balanced_contextual_mean_category_v1 | 0.012 / 42 | not committed to state; no quality score claimed | — / — / — |
| 3 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 4 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 5 | heads / class_balanced_contextual_mean_category_v1 | 0.012 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 6 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 7 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 8 | heads / class_balanced_contextual_mean_category_v1 | 0.012 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 9 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 42 | not committed to state; no quality score claimed | — / — / — |
| 10 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 42 | not committed to state; no quality score claimed | — / — / — |
| 11 | last_block / class_balanced_contextual_mean_category_v1 | 0.012 / 42 | not committed to state; no quality score claimed | — / — / — |
| 12 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 13 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 14 | last_block / class_balanced_contextual_mean_category_v1 | 0.012 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 15 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 16 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 17 | last_block / class_balanced_contextual_mean_category_v1 | 0.012 / 2026 | not committed to state; no quality score claimed | — / — / — |

Validation contains 475 positive and 493 negative rows. Undefined class rates remain unavailable.

| Model / source | Layer | Positive / negative support | TP / TN / FP / FN | Recall | Specificity | Precision | F1 | Balanced accuracy |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| live balanced baseline / pooled | semantic | 475 / 493 | 246 / 155 / 338 / 229 | 51.79% | 31.44% | 42.12% | 46.46% | 41.61% |
| live balanced baseline / AI4Privacy/OpenPII | semantic | 133 / 39 | 62 / 14 / 25 / 71 | 46.62% | 35.90% | 71.26% | 56.36% | 41.26% |
| live balanced baseline / gretel | semantic | 98 / 54 | 70 / 12 / 42 / 28 | 71.43% | 22.22% | 62.50% | 66.67% | 46.83% |
| live balanced baseline / nemotron-pii | semantic | 206 / 384 | 102 / 118 / 266 / 104 | 49.51% | 30.73% | 27.72% | 35.54% | 40.12% |
| live balanced baseline / privy | semantic | 38 / 16 | 12 / 11 / 5 / 26 | 31.58% | 68.75% | 70.59% | 43.64% | 50.16% |
| live balanced baseline / pooled | pipeline | 475 / 493 | 427 / 143 / 350 / 48 | 89.89% | 29.01% | 54.95% | 68.21% | 59.45% |
| live balanced baseline / AI4Privacy/OpenPII | pipeline | 133 / 39 | 124 / 13 / 26 / 9 | 93.23% | 33.33% | 82.67% | 87.63% | 63.28% |
| live balanced baseline / gretel | pipeline | 98 / 54 | 95 / 11 / 43 / 3 | 96.94% | 20.37% | 68.84% | 80.51% | 58.65% |
| live balanced baseline / nemotron-pii | pipeline | 206 / 384 | 175 / 112 / 272 / 31 | 84.95% | 29.17% | 39.15% | 53.60% | 57.06% |
| live balanced baseline / privy | pipeline | 38 / 16 | 33 / 7 / 9 / 5 | 86.84% | 43.75% | 78.57% | 82.50% | 65.30% |
| attempt 0 / pooled | semantic | 475 / 493 | 246 / 156 / 337 / 229 | 51.79% | 31.64% | 42.20% | 46.50% | 41.72% |
| attempt 0 / AI4Privacy/OpenPII | semantic | 133 / 39 | 62 / 14 / 25 / 71 | 46.62% | 35.90% | 71.26% | 56.36% | 41.26% |
| attempt 0 / gretel | semantic | 98 / 54 | 70 / 12 / 42 / 28 | 71.43% | 22.22% | 62.50% | 66.67% | 46.83% |
| attempt 0 / nemotron-pii | semantic | 206 / 384 | 102 / 119 / 265 / 104 | 49.51% | 30.99% | 27.79% | 35.60% | 40.25% |
| attempt 0 / privy | semantic | 38 / 16 | 12 / 11 / 5 / 26 | 31.58% | 68.75% | 70.59% | 43.64% | 50.16% |
| attempt 0 / pooled | pipeline | 475 / 493 | 427 / 144 / 349 / 48 | 89.89% | 29.21% | 55.03% | 68.27% | 59.55% |
| attempt 0 / AI4Privacy/OpenPII | pipeline | 133 / 39 | 124 / 13 / 26 / 9 | 93.23% | 33.33% | 82.67% | 87.63% | 63.28% |
| attempt 0 / gretel | pipeline | 98 / 54 | 95 / 11 / 43 / 3 | 96.94% | 20.37% | 68.84% | 80.51% | 58.65% |
| attempt 0 / nemotron-pii | pipeline | 206 / 384 | 175 / 113 / 271 / 31 | 84.95% | 29.43% | 39.24% | 53.68% | 57.19% |
| attempt 0 / privy | pipeline | 38 / 16 | 33 / 7 / 9 / 5 | 86.84% | 43.75% | 78.57% | 82.50% | 65.30% |
| attempt 1 / pooled | semantic | 475 / 493 | 243 / 157 / 336 / 232 | 51.16% | 31.85% | 41.97% | 46.11% | 41.50% |
| attempt 1 / AI4Privacy/OpenPII | semantic | 133 / 39 | 60 / 14 / 25 / 73 | 45.11% | 35.90% | 70.59% | 55.05% | 40.51% |
| attempt 1 / gretel | semantic | 98 / 54 | 70 / 12 / 42 / 28 | 71.43% | 22.22% | 62.50% | 66.67% | 46.83% |
| attempt 1 / nemotron-pii | semantic | 206 / 384 | 102 / 120 / 264 / 104 | 49.51% | 31.25% | 27.87% | 35.66% | 40.38% |
| attempt 1 / privy | semantic | 38 / 16 | 11 / 11 / 5 / 27 | 28.95% | 68.75% | 68.75% | 40.74% | 48.85% |
| attempt 1 / pooled | pipeline | 475 / 493 | 426 / 145 / 348 / 49 | 89.68% | 29.41% | 55.04% | 68.21% | 59.55% |
| attempt 1 / AI4Privacy/OpenPII | pipeline | 133 / 39 | 123 / 13 / 26 / 10 | 92.48% | 33.33% | 82.55% | 87.23% | 62.91% |
| attempt 1 / gretel | pipeline | 98 / 54 | 95 / 11 / 43 / 3 | 96.94% | 20.37% | 68.84% | 80.51% | 58.65% |
| attempt 1 / nemotron-pii | pipeline | 206 / 384 | 175 / 114 / 270 / 31 | 84.95% | 29.69% | 39.33% | 53.76% | 57.32% |
| attempt 1 / privy | pipeline | 38 / 16 | 33 / 7 / 9 / 5 | 86.84% | 43.75% | 78.57% | 82.50% | 65.30% |

| Model | Version | Parameters / trainable | Hidden / FF / layers / heads / context / vocabulary | Scope |
| --- | --- | ---: | --- | --- |
| live balanced baseline | v0.3.0+train.2 | 36756 / 660 | 32 / 64 / 2 / 4 / 96 / 512 | six contextual heads; encoder frozen |
| attempt 0 | v0.3.0+train.3 | 36756 / 660 | 32 / 64 / 2 / 4 / 96 / 512 | six contextual heads; encoder frozen |
| attempt 1 | v0.3.0+train.3 | 36756 / 660 | 32 / 64 / 2 / 4 / 96 / 512 | six contextual heads; encoder frozen |

| Attempt | Row-based held-out exact before → after | Sensitive recall before → after | Clean specificity before → after | Severity/action regression | Diagnostic loss | Supervised objective |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 12.50% → 12.50% | 100.00% → 100.00% | 25.00% → 25.00% | 0.00% | 0.5072279681103204 | 1.9704265463529917 |
| 1 | 12.50% → 12.50% | 100.00% → 100.00% | 25.00% → 25.00% | 0.00% | 0.5072279681103204 | 1.9704265463529917 |

Legacy average_loss measures weighted classification distance. The optimized objective uses sensitivity CE + visibility CE + category BCE averaged across labels, preserving class balance and original total weight. The classification-distance diagnostic measures a different quantity.

| Accepted attempt | Actual training class rows | Raw class weights | Effective class weights | Clean / sensitive objective mass |
| ---: | --- | --- | --- | --- |
| 0 | 221 / 35 | 221.0 / 35.0 | 128.0 / 128.0 | 0.5 / 0.5 |
| 1 | 221 / 35 | 221.0 / 35.0 | 128.0 / 128.0 | 0.5 / 0.5 |

Model and training identities, parameter dimensions/counts, trainable/frozen tensors, publication changes, held-out guards, loss definitions, paired predictions, sampling inventories and immutable source/report commitments are retained in the JSON evidence. Service timings exclude browser overhead and do not establish production latency.

- All 18 optimizer attempts are freshly fitted; matched representation/seed treatments use identical training and held-out targets and original weights.
- Quota roles use provisional existing contextual targets, not independent human contextual labels or external annotation-presence truth.
- Sparse authored families can receive increased row exposure and half the class objective mass; this supplies no new supervision or broad coverage guarantee.
- All attempts start from the same seeded encoder/live train.2 base; parameter counts and profile names do not rank measured quality.
- Validation and development are reused exploratory evidence; untouched generalization and statistical superiority remain unestablished.
- The optimized CE/mean-BCE objective and legacy weighted classification-distance diagnostic have different meanings/scales.
- Optimizer trajectory losses and intermediate shape-aware state fingerprints are runtime-recorded; raw scalar trace does not independently reconstruct intermediate states.
- The .012 one-step control matches nominal total rate, not realized displacement under changing directions, clipping and float32 addition.
- Severity/visibility/action privacy truth cannot be inferred from validation annotation presence; fixture gates are separately provisional.
- Confidence calibration and representative production latency remain unmeasured; timings describe only observed service calls.
- Previous studies remain separate archived evidence; no prior candidate endpoint or protected final rows/labels are opened.

| Fresh original development | TP / TN / FP / FN | Recall | Specificity | Precision | F1 |
| --- | --- | ---: | ---: | ---: | ---: |
| semantic | 146 / 76 / 162 / 118 | 55.30% | 31.93% | 47.40% | 51.05% |
| pipeline | 242 / 69 / 169 / 22 | 91.67% | 28.99% | 58.88% | 71.70% |

Fresh original development is a reference measurement before the grid; it supplies no candidate selection evidence.

| Attempt | Sampling mode | Actual authored sensitive / clean | Public / bootstrap | Unique train rows | Authored families |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 | role quota | 32 / 32 | 189 / 3 | 256 | 10 |
| 1 | role quota | 32 / 32 | 189 / 3 | 256 | 10 |
| 2 | role quota | - / - | - / - | - | - |
| 3 | role quota | - / - | - / - | - | - |
| 4 | role quota | - / - | - / - | - | - |
| 5 | role quota | - / - | - / - | - | - |
| 6 | role quota | - / - | - / - | - | - |
| 7 | role quota | - / - | - / - | - | - |
| 8 | role quota | - / - | - / - | - | - |
| 9 | role quota | - / - | - / - | - | - |
| 10 | role quota | - / - | - / - | - | - |
| 11 | role quota | - / - | - / - | - | - |
| 12 | role quota | - / - | - / - | - | - |
| 13 | role quota | - / - | - / - | - | - |
| 14 | role quota | - / - | - / - | - | - |
| 15 | role quota | - / - | - / - | - | - |
| 16 | role quota | - / - | - / - | - | - |
| 17 | role quota | - / - | - / - | - | - |

Quota preflight inventories describe the exact source-bound selection before RPC. Accepted response audits must match; rejected updates receive no invented model score.

| Attempt | Initial sensitivity CE | Initial visibility CE | Initial mean category BCE | Initial optimized objective |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 1.433733586836074 | 0.27225647996916075 | 0.26443647954775695 | 1.9704265463529917 |
| 1 | 1.433733586836074 | 0.27225647996916075 | 0.26443647954775695 | 1.9704265463529917 |

| Attempt | Optimizer treatment | Steps × rate | Runtime-recorded objective before / after | Clipped coordinates per step | Final transported maximum |
| ---: | --- | --- | --- | --- | --- |
| 0 | one_step_003 | 1 × 0.003 | 1.9704265463529917 / 1.9687754845645433 | [0] | 0.0005573584930971265 |
| 1 | four_steps_003 | 4 × 0.003 | 1.9704265463529917 / 1.9639379456768338 | [0, 0, 0, 0] | 0.0022083267103880644 |
| 2 | one_step_012 | 1 × 0.012 | unmeasured | unmeasured | unmeasured |
| 3 | one_step_003 | 1 × 0.003 | unmeasured | unmeasured | unmeasured |
| 4 | four_steps_003 | 4 × 0.003 | unmeasured | unmeasured | unmeasured |
| 5 | one_step_012 | 1 × 0.012 | unmeasured | unmeasured | unmeasured |
| 6 | one_step_003 | 1 × 0.003 | unmeasured | unmeasured | unmeasured |
| 7 | four_steps_003 | 4 × 0.003 | unmeasured | unmeasured | unmeasured |
| 8 | one_step_012 | 1 × 0.012 | unmeasured | unmeasured | unmeasured |
| 9 | one_step_003 | 1 × 0.003 | unmeasured | unmeasured | unmeasured |
| 10 | four_steps_003 | 4 × 0.003 | unmeasured | unmeasured | unmeasured |
| 11 | one_step_012 | 1 × 0.012 | unmeasured | unmeasured | unmeasured |
| 12 | one_step_003 | 1 × 0.003 | unmeasured | unmeasured | unmeasured |
| 13 | four_steps_003 | 4 × 0.003 | unmeasured | unmeasured | unmeasured |
| 14 | one_step_012 | 1 × 0.012 | unmeasured | unmeasured | unmeasured |
| 15 | one_step_003 | 1 × 0.003 | unmeasured | unmeasured | unmeasured |
| 16 | four_steps_003 | 4 × 0.003 | unmeasured | unmeasured | unmeasured |
| 17 | one_step_012 | 1 × 0.012 | unmeasured | unmeasured | unmeasured |

Trace losses are runtime-recorded on the same training batch; intermediate fingerprints do not independently reconstruct states. The .012 control matches nominal total rate, not realized displacement. Transported deltas and rounded parameter displacement can differ.

Fresh optimizer paired prediction changes, metric differences, immutable inventories, raw/report/response/model identities and service latency summaries remain in JSON. Archived phase04 quota inventories prove selected-input continuity and do not rank this study.

