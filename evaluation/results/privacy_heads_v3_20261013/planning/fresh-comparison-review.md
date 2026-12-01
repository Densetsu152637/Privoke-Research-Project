# PH3-FRESH-REVIEW — independent raw-evidence reconciliation

Status: **PASS; ready for root review.** No unresolved material evidence discrepancy. This accepts the fixed comparison as reported research evidence, not model promotion. Reviewed 2026-10-13; source and executor outputs were read-only. No fitting, inference, tuning, Git mutation or service operations were performed by this reviewer.

Exact human goal: “Can you then train V3s heads for privacy? This can be a lengthy training session. Once this is done run a fresh eval comparing them with V1”. This milestone independently reconstructs the final fresh six-model comparison after the separately accepted data, cache, fit and export gates.

## Method and coverage

Retained independent host audit: [fresh-raw-audit.py](fresh-raw-audit.py), SHA256 `fc255650edff7e051c82feeb3a3642f1587e6a11d6c7467117a4f21c70713fc0`. It uses stdlib and generated protobuf types, without importing the shared scorer/controller. Final invocation:

```text
evaluation/.venv-v3-study/Scripts/python.exe evaluation/results/privacy_heads_v3_20261013/planning/fresh-raw-audit.py --models v1-efficient v1-balanced v1-quality v3-efficient v3-balanced v3-quality --final
```

Exit 0. [fresh-audit/final.json](fresh-audit/final.json), SHA256 `57bf0abb7e8262406784572d2b4c7bd27b3656c0b8b460d0bfde1dc797f6f4ce`, binds all six independently rebuilt per-model reports. Only completed model directories were audited; the final invocation reconciled all 9,360 scored requests and 24 separate warmups. All six have 1,560 cases, four warmups and zero transport/runtime errors. No missing/error cases were excluded from denominators.

For every original request/response protobuf and record/timing pair, the audit independently checked deterministic request bytes, case/text/request identity, native model identity, empty wire visibility/source/target hints, nonempty requested layers `[4]`, and sole actual executed semantic layer 4 with successful status. Packed classification was independently decoded and reconciled to named values and action coherence. It checked truth/record equality, request-ID uniqueness, timing consistency and directory completeness.

Independent reconstruction covers joint, packed/category exactness, contextual sensitivity, severity, visibility and allowed action; all/category-bearing/multilabel/sensitive/clean/PU/explicit slices; each category's precision/recall/F1 and macro/micro aggregates; severity/visibility confusion matrices including ERROR; allowed-action under/over distances; descriptive latency; and paired gains, regressions and casewise harms. Rebuilt summaries and all paired analyses equal the executor analysis exactly. All 37,440 scored raw files were independently hashed and reconcile exactly to the executor inventory.

Registry/model seals, ORIGINAL/copy bindings, V3 manifest/blob/config/vocabulary/evidence hashes, R3 data/proof bindings, 159 live source hashes and fixed historical exclusion inputs reconcile. No old protected-final payload was opened. Earlier admitted label truth and fit mechanics were not reopened or retuned.

## Results and paired tradeoffs

The fresh workload contains 35 authored groups and 1,560 related renditions: 720 category-bearing disclosures, 810 contextually sensitive rows including 90 category-empty S1 rows, and 750 clean controls. Labels remain assistant-provisional synthetic labels. Contextual sensitivity is distinct from literal annotation/PII presence.

| Model | Joint /1,560 | Category-bearing joint /720 | Macro category F1 | Sensitive recall /810 | Clean specificity /750 |
| --- | ---: | ---: | ---: | ---: | ---: |
| V1 efficient | 51 | 0 | 0.000000 | 605 | 360 |
| V3 efficient | 358 | 64 | 0.531561 | 763 | 564 |
| V1 balanced | 105 | 0 | 0.000000 | 634 | 674 |
| V3 balanced | 396 | 77 | 0.596718 | 757 | 520 |
| V1 quality | 22 | 0 | 0.014924 | 709 | 82 |
| V3 quality | 360 | 48 | 0.444343 | 663 | 494 |

| V3 versus same-tier V1 | Joint improved / regressed | Net joint gain /1,560 | Category-bearing joint improved / regressed | Action under-distance worsened cases | Action over-distance worsened cases |
| --- | ---: | ---: | ---: | ---: | ---: |
| Efficient | 318 / 11 | 307 | 64 / 0 | 43 | 84 |
| Balanced | 313 / 22 | 291 | 77 / 0 | 71 | 182 |
| Quality | 348 / 10 | 338 | 48 / 0 | 105 | 161 |

All action-harm comparisons have 1,560 comparable pairs and zero error pairs. These are counts of cases whose distance worsens, not summed distance units. Aggregate under/over distance units change efficient `218/747 → 62/325`, balanced `293/148 → 96/349`, quality `153/736 → 144/365`. Allowed-action correctness changes `924 → 1,315`, `1,141 → 1,254`, and `695 → 1,211` respectively, each /1,560.

All three V3 models improve joint accuracy and category F1. Balanced clean specificity falls `674 → 520` /750; quality contextual sensitivity recall falls `709 → 663` /810. Every tier has casewise action regressions despite better aggregate action correctness. The best category-bearing joint result is only 77/720. These tradeoffs must accompany improvement claims; the comparison does not establish privacy mastery, universally improved decisions or deployment readiness.

## Immutable evidence bindings

All paths below are relative to `evaluation/results/privacy_heads_v3_20261013/`.

| Artifact | SHA256 |
| --- | --- |
| `protocol.json` | `230ec5a5f6f2330e3076523e0a8b30e682f76bc87f3d4a72ea2bdd4c36a833f6` |
| 159-file source closure | `f2a46c0095aba3346154480df25a18024dd02cdb39bf0b2e9e8e244291f8a297` |
| `data/release-03/manifest.json` | `9f443b0123c65caec2fbf9aa9ff213578841f28068e094e91593e3cc7de08da1` |
| Fresh eval JSONL | `cbc52730b8ac7abb8f7274a08b00cf0ed9b7990645bfbd9d31e7f817daed8d39` |
| `comparison/registry.json` | `d124ef10d1e37a08d126c17fd714e03ba4cc66e8a99bb864c7183ab99f3a9363` |
| `comparison/analysis.json` | `98edb4166bf97742d9c766456ffc14b5d8af20bf205f00486fa54584183699ce` |
| `comparison/raw-inventory.json` | `020d560fb205f2622bb6ab3187a981daffcf62d70b0d3b4545a5d055e88681a2` |
| `comparison/audit-run-01.json` | `5534f7e0a65f653119ce0cafde8b2b58a60b35a26a553d34e9d06efa7bea5ef4` |

Exact replay uses the protocol's 159-file **working-tree** source closure and retained `source-bytes/<sha>` snapshots. Pre-existing dirty implementation was preserved and excluded from scoped task commits; Git HEAD alone is not the full tested source. The separately reviewed standalone finalizer and its corrective provenance remain bound by [export-finalizer-review.md](export-finalizer-review.md) and [postfit-review.md](postfit-review.md).

The executor audit record reports exit 0, all rows reconciled and stopped owned processes/free port 50371. Root/executor separately verified cleanup with privileged process inspection. This reviewer checked those records, without independently probing processes or ports. The malformed unused cleanup-transfer artifact is not cleanup evidence; the retained actual lifecycle record is authoritative.

## Interpretation and stopping criteria

Freshness means the admitted sealed synthetic short-disclosure/control workload with split-disjoint authored components/entities/framing and no prohibited identical assertion/entity-amount skeleton reuse. General privacy concepts are shared. No universal historical semantic novelty, indirect/adversarial performance, real-world safety or causal architecture/pretraining advantage is claimed. Related renditions are not independent observations; no naive row-level confidence interval is justified. Host batch-one loop latency is descriptive, not a controlled service SLA.

Exports were fixed before model-side fresh comparison payload/features/predictions access. Permitted author/reviewer prefit label audits are distinct and must not be erased by a claim that nobody accessed the fresh authored payload before export.

The bounded raw audit is complete. Root may use these results for documentation integration with the stated tradeoffs and provenance. Final document claims require review of their stable final bytes. Instruction owners reloaded after compaction: custom-workflow `AGENTS.md`, leaf, critic, research, data-analysis, validation and subagent-coordination; project semantic-only/host-Python constraints remain applied. No source changes or commits belong to this review.
