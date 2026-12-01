# Mean-category fuzzer model quality

PARTIAL; no completed outcome certified

All 12 mean-category attempts start independently from the same exact live balanced train.2 model. Each target class receives half the original total training weight, preserving within-class relative weights.

| Attempt | Strategy / objective | Rate / seed | Outcome | Pipeline recall / specificity / balanced accuracy |
| ---: | --- | --- | --- | ---: |
| 0 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 42 | not committed to state; no quality score claimed | — / — / — |
| 1 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 2 | heads / class_balanced_contextual_mean_category_v1 | 0.003 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 3 | heads / class_balanced_contextual_mean_category_v1 | 0.01 / 42 | not committed to state; no quality score claimed | — / — / — |
| 4 | heads / class_balanced_contextual_mean_category_v1 | 0.01 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 5 | heads / class_balanced_contextual_mean_category_v1 | 0.01 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 6 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 42 | not committed to state; no quality score claimed | — / — / — |
| 7 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 8 | last_block / class_balanced_contextual_mean_category_v1 | 0.003 / 2026 | not committed to state; no quality score claimed | — / — / — |
| 9 | last_block / class_balanced_contextual_mean_category_v1 | 0.01 / 42 | not committed to state; no quality score claimed | — / — / — |
| 10 | last_block / class_balanced_contextual_mean_category_v1 | 0.01 / 1337 | not committed to state; no quality score claimed | — / — / — |
| 11 | last_block / class_balanced_contextual_mean_category_v1 | 0.01 / 2026 | not committed to state; no quality score claimed | — / — / — |

Validation contains 475 positive and 493 negative rows. Undefined class rates remain unavailable.

| Model / source | Layer | Positive / negative support | TP / TN / FP / FN | Recall | Specificity | Precision | F1 | Balanced accuracy |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |

| Model | Version | Parameters / trainable | Hidden / FF / layers / heads / context / vocabulary | Scope |
| --- | --- | ---: | --- | --- |

| Attempt | Row-based held-out exact before → after | Sensitive recall before → after | Clean specificity before → after | Severity/action regression | Diagnostic loss | Supervised objective |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |

Legacy average_loss measures weighted classification distance. The new objective uses sensitivity CE + visibility CE + category BCE averaged over labels for both training strategies. Historical summed-category controls and new mean-category treatments optimize differently scaled losses; losses are not interchangeable quality scores.

| Accepted attempt | Actual training class rows | Raw class weights | Effective class weights | Clean / sensitive objective mass |
| ---: | --- | --- | --- | --- |

Model and training identities, parameter dimensions/counts, trainable/frozen tensors, publication changes, held-out guards, loss definitions, paired predictions, sampling inventories and immutable source/report commitments are retained in the JSON evidence. Service timings exclude browser overhead and do not establish production latency.

- Historical controls were archived, not refitted or randomized contemporaneously; comparisons are exploratory.
- Category-gradient dominance is an unmeasured hypothesis; task loss magnitudes are not gradient norm measurements.
- Model names and parameter counts are not quality rankings; the seeded encoder and live base include authored supervision and prior training.
- Training samples contain only 6, 8 or 9 sensitivity-positive rows; class balancing amplifies sparse provisional targets.
- Presence annotations do not establish contextual severity, visibility, complete span recovery or action correctness.
- Validation and development are reused; untouched generalization and statistical superiority remain unestablished.
- Diagnostic distance, summed-category objective and mean-category objective have different scales and meanings.
- Confidence calibration and representative production latency remain unestablished.
- Prior failed studies remain separate evidence; no protected final examples or labels are opened.

| Attempt | Sensitivity CE | Visibility CE | Mean category BCE | True objective |
| ---: | ---: | ---: | ---: | ---: |

| New attempt | Historical summed-category control | Control outcome | Pipeline recall / specificity |
| ---: | ---: | --- | ---: |

Historical controls use identical ordered original training and held-out inputs, but were run earlier. They do not select the new winner. Paired prediction changes and source-specific metrics remain in JSON.
