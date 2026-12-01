# Independent NER cache and optional cascade review

Review checkpoint: root HEAD `945e1a4cb32e7311f828166792231199045e6edd`; configured Specialist/high, balanced ceiling. Tracked files were read only. No Docker, live scoring, model writes, or protected-final reads. Independent quantitative evidence is `cache-parity.json`, SHA256 `246b8df09622da074c3ff00a2a20f898e8796a679461edc17e41f89391186fc3`.

## Consequential preflight defect

`evaluation/evaluate-contextual-regressions.py:198-200` compares raw file SHA256 against the reviewed receipt. The tracked receipt at `paper/research/contextual-cascade-fixture-review.json:4,6` pins the LF versions, while this Windows checkout has CRLF versions. Thus an unchanged bind mount of these root files fails the reviewed-input check before scoring:

| Input | Raw root SHA256 | SHA256 after CRLF-to-LF normalization / receipt pin |
| --- | --- | --- |
| `evaluation/datasets/contextual-cascade-regressions.jsonl` | `6f6d0089dae90025e34ddc64e96bc5508ed53f9b0f18e17bdd10e27676c1443c` | `d6c7d5d87235cd6b0f9d24eac43b30c3ace9f0bf4f421ef5d5d812de79827a17` |
| `paper/research/contextual-cascade-rubric.md` | `1efb219ab17848ad4d64d3e456ea89e71534c5e7e2aaa58cc08f7bd363d1957a` | `30ce98dbac3de4943839123d9e8de41c6c5190124399c6e5821cfe5f391e6d56` |

The bank has 48 CRLF line endings; the rubric has 25. This is a serialization/provenance mismatch, not a disagreement with the labels. Resolve by explicitly defining the review-input text hash convention and recording raw execution SHA separately, or execute preserved reviewed LF copies. Keep review pins meaningful. Smallest check: preflight against the exact files mounted in the evaluator, plus an LF/CRLF equivalence test and a real content-change rejection test.

## Cache evidence and its limits

The two archives each contain 502 unique identical IDs, with an exact truth/group join to the allowed development metadata. Every stored row field except elapsed time matches, including list order, classification, action, confidence, and layer metadata. There are zero mismatches. Both independently recomputed confusion matrices are TP193/TN225/FP13/FN71.

| Recorded internal latency (ms) | Before | After |
| --- | ---: | ---: |
| Median | 200.673606 | 23.150700 |
| Linear interpolated p95 | 242.970530 | 27.265239 |
| First row | 370.970901 | 25.829897 |
| Median excluding first row | 200.669976 | 23.139532 |

The archives omit evidence text/spans, layer visibility/confidence, and masked output; their equality cannot be established from these files. They also omit attached runtime-image/model-package provenance and cache state. First-row latency is not a certified cold start; these timings are not end-to-end browser/network latency. Parent-reported old/new image identities and Docker 89/109-pass checks are separate evidence, not independently executed here. A complete acceptance claim still needs exact live full-response parity, concurrent repeated-call determinism, and bounded steady-state memory/throughput observations.

`extension/client-runtime/src/NER/ner_detector.py:22-49,60-71` protects construction with the global lock and inference/conversion with the per-entry lock, returns no shared Doc, and does not cache load failures. The two-entry LRU bounds cache entries, not active evicted pipelines or spaCy vocabulary memory. The docs state that limitation. No concrete new cache correctness regression was found in the inspected runtime path.

## Optional gate checks cleared within inspected scope

`pipeline.py:253-353` uses one immutable semantic model snapshot for raw classifications and their identity; validates finite bounded presence probability/thresholds; preserves original semantic results on a presence error; and marks the semantic layer error so an otherwise ALLOW result becomes WARN. Existing WARN/BLOCK actions are preserved. Ordinary semantic failures do not invoke the gate. Regex BLOCK short circuit gives NOT_RUN. `pipeline.py:416-438` remaps raw semantic trace evidence and active results together. The gate remains explicit and restricted to the original streamed semantic classifier; ordinary requests retain their old behavior.

The cascade evaluator binds all six fixed comparisons, freezes all validation calibration choices, verifies ordinary/gated/regex-NER parity, and requires all six selected-validation proofs or explicit ineligible skips before opening development rows. It rejects nonfinite or missing applied traces and wrong model identities. Image strings are supplied orchestration provenance, not Docker-inspected by these evaluator scripts; actual bound-image evidence remains a root responsibility. No additional consequential gate defect was established by this source review.

The corrected tracked fixture has exactly 24 controls, 17 disclosures, and 7 excluded ambiguous rows. All seven ambiguous rows have null binary truth and action target/set fields and false context/action eligibility; all four visibility hints are explicit P0/PU/P4/P3. Descriptive category anchors on excluded ambiguous rows do not become scored private-context truth. The regression scorer separates binary presence, context eligibility, action accuracy, and minimum review-action diagnostics. Professor confirmation remains pending. No case scores or default safety/promotion conclusion are claimed.
