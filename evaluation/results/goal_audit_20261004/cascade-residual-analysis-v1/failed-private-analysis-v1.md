# Residual false-positive floor in the original-control cascade

This aggregate-only recomputation uses the archived original-control collection, selected validation, and development predictions. It reads no final examples and performs no inference or threshold selection.

Source: `d1e7e3ca77eaef9101907e9082fee3bc0dcbf766`. Study manifest SHA-256: `45fd843f4590e43ee7ab740c1c5b8aa5e34b785a56140c3ea98ab4ed5773c792`. Frozen selection SHA-256: `c520e72b97165aba8739e627537629eb5caab1db8e941532935365c28343fae9`.

## Regex/NER-only validation ceiling

The collected `nonsemantic` outcome contains regex and NER only. Its false positives are a hard floor for any gate that changes only semantic execution while leaving regex/NER behavior unchanged.

| Profile collection | TP | TN | FP | FN | Recall | Specificity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| efficient | 365 | 466 | 27 | 110 | 76.8421% | 94.5233% |
| balanced | 365 | 466 | 27 | 110 | 76.8421% | 94.5233% |
| quality | 365 | 466 | 27 | 110 | 76.8421% | 94.5233% |

Matched regex+NER-only outcomes were identical across profiles: TP/TN/FP/FN = 365/466/27/110 on 475 positive and 493 clean validation rows. The theoretical specificity ceiling with perfect semantic-only suppression is **94.5233%**. At a 90% target and 493 clean rows, no more than 49 false positives are affordable. Therefore the joint 90/90 target is **possible in principle**; this is a necessary-condition bound, not a learned-model performance estimate.

## Observed selected-gate false positives

Counts below classify returned per-layer findings among rows the full gated pipeline labels positive when the dataset label is clean. Exact layer-pattern cells overlap only as displayed; they are descriptive co-occurrences, not counterfactual causes. `no_presence_trace` is a no-trace path, not a separately audited reason code.

### Selected Validation

| Profile | FP / clean | Regex | NER | Semantic | Multi-layer overlap | No trace | Applied retained path | Applied nonsemantic path |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| efficient | 129/493 | 12 | 17 | 107 | 7 | 4 | 115 | 10 |
| balanced | 127/493 | 12 | 17 | 104 | 6 | 4 | 112 | 11 |
| quality | 156/493 | 12 | 17 | 133 | 6 | 4 | 141 | 11 |
### Development

| Profile | FP / clean | Regex | NER | Semantic | Multi-layer overlap | No trace | Applied retained path | Applied nonsemantic path |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| efficient | 63/238 | 7 | 6 | 54 | 4 | 1 | 59 | 3 |
| balanced | 69/238 | 7 | 6 | 60 | 4 | 1 | 65 | 3 |
| quality | 79/238 | 7 | 6 | 70 | 4 | 1 | 76 | 2 |

## Interpretation and limitations

A high regex/NER-only false-positive floor means additional presence-model training alone cannot achieve the requested specificity if it is restricted to suppressing semantic findings. It does not show that regex/NER should be changed: those layers also provide detections and actions that require separate contextual/action validation. Returned layer detections overlap and combine through pipeline policy, so this table is not a causal attribution. The already reported binary-proxy and provisional-fixture limitations remain; final 498 is locked and unscored. Source-family tables in `aggregate.json` use only the first two namespace components of group IDs.

Recompute: `python -B evaluation/results/goal_audit_20261004/cascade-residual-analysis-v1/analyze.py` (read-only inputs; output files are fresh ignored artifacts).
