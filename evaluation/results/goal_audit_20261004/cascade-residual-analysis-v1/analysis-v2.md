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

Matched regex+NER-only outcomes were identical across profiles: TP/TN/FP/FN = 365/466/27/110 on 475 positive and 493 clean validation rows. The conditional specificity ceiling if semantic-only detections were fully suppressed is **94.5233%**. At a 90% target and 493 clean rows, no more than 49 false positives are affordable. This bound does not rule out the specificity target; it does not establish that a learned model can attain it or that recall can be preserved.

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

### Development regex/NER-only union

From stored ordinary and gated layer findings (not a new RPC), the common regex/NER union is TP/TN/FP/FN 193/225/13/71, with conditional specificity ceiling 94.5378%. At the 90% specificity target, at most 23 false positives are allowed on 238 clean rows. This bound does not rule out the specificity target; it does not establish learned attainability. The aggregate JSON gives clean denominators and layer detections by whitelisted source prefix; unknown prefixes are merged into `other_source`.


## Interpretation and limitations

The validation and development specificity ceilings show whether the immutable regex/NER false-positive floor itself rules out 90% specificity. A ceiling below 90% rules out that target for a gate that leaves regex/NER behavior unchanged; a ceiling at or above 90% merely does not rule it out. Neither result establishes that a learned gate can attain the ceiling or preserve recall. This analysis does not show that regex/NER should be changed: those layers also provide detections and actions that require separate contextual/action validation. Returned layer detections overlap and combine through pipeline policy, so this table is not a causal attribution. The already reported binary-proxy and provisional-fixture limitations remain; final 498 is locked and unscored. Source-family tables in `aggregate-v2.json` use only the first group_id namespace prefix; unrecognized prefixes are folded into `other_source` and counted without being named.

Recompute: `python -B evaluation/results/goal_audit_20261004/cascade-residual-analysis-v1/analyze-v2.py` (read-only inputs; output files are fresh ignored artifacts).
