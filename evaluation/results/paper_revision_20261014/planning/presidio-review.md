# PAPER14-REVIEW: independent Presidio reference audit

Status: ready for review; protocol and point-estimate/count evidence pass the
independent audit with the interpretation limits below. Reviewer:
`/root/paper_comparators`; immediate manager `/root`.
Date: 2026-10-14 Australia/Sydney. Sole owned write is this ignored review record.
Read-only review: no inference, fitting, output regeneration, or model changes.

## Frozen protocol and input audit

Protocol:
`evaluation/results/paper_revision_20261014/presidio-au3/protocol.json`
SHA256 `eab5ca47221f4cd4b4c91cd9688cf9435bb7b4be7be042873112b5d2cce564f0`.
Projected-input SHA256:
`64c69e5526a83b4d536655f2a3a19422bb5eec3bad0991855f8f0799918c2e5a`.
Both match the parent's pre-dispatch handoff. The retained execution reservation
specifies one unchanged wrapper invocation, physical invocation 1, no ambiguous
retry, and these same protocol/projection hashes.

Independent checks ran through host
`evaluation/.venv-v1-v3-pipeline/Scripts/python.exe -` using standard-library JSON
and SHA256, without importing the experiment's analysis helpers or running the
recognizer. All checks below passed, commands exited 0:

- Rehashed protocol, projection, preparation script, provenance, wrapper,
  release-07 manifest and original FRESH payload against their pins.
- Compared all 1,560 source/projected/provenance rows directly in order. IDs,
  original text bytes as decoded UTF-8, group IDs, true classification, row index,
  text SHA256, family and audience-expression group matched. All IDs unique.
- Independently evaluated truth as sensitivity other than S0 **or** a nonempty
  true category list: 810 positive and 750 negative rows; 35 families and 24
  audience-expression groups. No audience hints enter the projected text input.
- Verified 28 installed `en_core_web_sm` asset files and 158 installed
  `presidio_analyzer` Python source files against frozen SHA256 maps, with zero
  mismatches. Their canonical inventory hashes and the native recognizer
  configuration's canonical hash match the protocol.
- Read preparation and unchanged `evaluation/run-presidio-baseline.py` source.
  Wrapper calls native AnalyzerEngine with English spaCy `en_core_web_sm`,
  threshold .5; detection is `bool(results)`. Per-row exceptions are retained.
  No PriVoke rules, audience/action remapping, or truth values are passed to
  `analyzer.analyze`. The projection field `expected_has_pii` is an adapter name
  for contextual truth, not an assertion of equivalent PII annotation semantics.

Configuration pins: Presidio 2.2.363; spaCy 3.7.5; en_core_web_sm 3.7.1. Wrapper
SHA256 `df88a4f0935507631c9f19ca2b65f7038c565b3c191c17b8828de4a0a3e440ac`.
Preparation instantiates the engine to enumerate configuration; its inspected
source contains no inference call. This supports preparation-before-inference,
while execution count must also be supported by the run handoff/log.

## Scientific acceptance constraints

This reference uses the same rows and binary target as PIPE3, but Presidio is a
configured entity recognizer and AU3 contains reused assistant-provisional
contextual labels developed for PriVoke. Differences diagnose behavior under
that target; they do not establish a general privacy-classifier ranking. Native
entity findings can be valid recognizer output on cases labeled contextually
safe. Do not call this the strongest Presidio configuration or independent
external validation. Unsupported severity/audience/category/action/joint outputs
are N/A, not zero. Direct analyzer timings cannot be compared to product RPC
timings as a speedup.

Use fixed positive/negative denominators 810/750; retain error counts separately
and include errors as incorrect in total and class-conditional correctness.
Successful-only confusion counts must not silently substitute their own smaller
denominators if errors exist. Same-ID paired binary changes must include the
categories-or-non-S0 predicate for each product prediction and align the exact
first-pass IDs. No causal attribution, significance claim, or sanitization/action
effectiveness follows from this recognizer comparison.

## Run audit

Stable parent handoff verified against actual bytes:

| Artifact under `presidio-au3/` | SHA256 |
| --- | --- |
| `handoff-01.json` | `b7bd2079e119cb053a77ca271d5e0ee0057b058a52553991e133bfdb8a18b093` |
| `raw.json` | `ce72efabc79cf4f58edda618acc7bf05790f7ecd0d2b197c73593a0aca4984d3` |
| `analysis.json` | `0fb898b44020a09a1856864fd29ff842a28c3ccfc291deb4db3a567f64ecde1a` |
| `hash-manifest.json` | `0b39df095970914a6eeb49f83d56800be92867ce98a060c6dcccce38bc64db85` |

All 11 file entries in the hash manifest match. The execution terminal records
one physical invocation, exit code 0, known outcome, 1,560 predictions and zero
errors. Its reservation hash matches the retained reservation. The reviewer did
not rerun the recognizer; invocation history is supported by these retained
execution records, not by a new process observation.

Independent standard-library audit loaded the stable raw JSON and checked:
1,560 unique predictions; exact projected row order/ID/group/truth; configuration,
threshold, supported entities and returned package versions against protocol;
all statuses `ok`; Boolean prediction agrees with whether the returned entity
list is nonempty. Recounted outcomes:

| Method | TP | TN | FP | FN | Errors | Binary correct /1,560 | Recall /810 | Specificity /750 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Configured Presidio | 367 | 539 | 211 | 443 | 0 | 906 (58.08%) | 45.31% | 71.87% |
| V1 efficient full pipeline | 544 | 494 | 256 | 266 | 0 | 1,038 (66.54%) | 67.16% | 65.87% |
| V1 balanced full pipeline | 771 | 318 | 432 | 39 | 0 | 1,089 (69.81%) | 95.19% | 42.40% |
| V1 quality full pipeline | 598 | 468 | 282 | 212 | 0 | 1,066 (68.33%) | 73.83% | 62.40% |
| V3 efficient full pipeline | 808 | 629 | 121 | 2 | 0 | 1,437 (92.12%) | 99.75% | 83.87% |
| V3 balanced full pipeline | 802 | 631 | 119 | 8 | 0 | 1,433 (91.86%) | 99.01% | 84.13% |
| V3 quality full pipeline | 810 | 641 | 109 | 0 | 0 | 1,451 (93.01%) | 100.00% | 85.47% |

For PIPE3, the reviewer independently decoded the first non-warmup pass
(`repeat=0`) from each of six protocol-pinned raw protobuf journals, using only
generated `privoke.v1.runtime_pb2` message classes, standard-library JSON/base64/
hashlib, and an ID map of the projected inputs. No study scoring helper was
imported. For every first-pass terminal: response-byte hash, request/response ID,
original input text, explicitly requested layers `[2,3,4]`, returned layer order,
successful/skipped layer status and unique case coverage were checked. Binary
prediction was recomputed directly as returned sensitivity other than S0 or a
nonempty category list. Every six-way comparison had all 1,560 cases and no
transport/layer error. This check did not repeat the prior full packed-classification,
artifact-identity, journal-chain or native-adapter audit; those remain supported
by PIPE3's separate retained reviews.

Paired binary correctness, each product package minus Presidio on the same IDs:

| Package | Gained correct | Lost correct | Both correct | Both incorrect | Net correct |
| --- | ---: | ---: | ---: | ---: | ---: |
| V1 efficient | 397 | 265 | 641 | 257 | +132 |
| V1 balanced | 536 | 353 | 553 | 118 | +183 |
| V1 quality | 459 | 299 | 607 | 195 | +160 |
| V3 efficient | 612 | 81 | 825 | 42 | +531 |
| V3 balanced | 607 | 80 | 826 | 47 | +527 |
| V3 quality | 613 | 68 | 838 | 41 | +545 |

Every paired cell and each binary confusion/count agreed with `analysis.json`
and the parent's handoff. Net correct equals product total minus 906, and each
four-cell paired table sums to 1,560. Checks exited 0. No raw evidence changed.

## Review verdict and publication limits

No blocking numerical or protocol finding in reviewed point estimates, counts
and paired changes. Ready for manager acceptance and manuscript use under the
stated comparison scope. Preserve these consequential distinctions:

- Presidio has higher clean specificity than all three original V1 packages,
  despite lower total correctness under this workload's class mix.
- Each V3 package has higher binary recall and specificity on these rows, yet
  there are 81/80/68 same-case losses. Aggregate improvement is not casewise
  dominance and does not prove equivalent-task general superiority.
- These are full-cascade product outcomes. Binary correctness is not joint
  severity/audience/category/action correctness, and 289 regex-early-blocked
  cases did not execute the semantic classifier.
- Reused PriVoke-developed synthetic labels are assistant-provisional and
  dependent by family/expression group. Same-case matching does not validate
  their ontology against Presidio's intended entity-recognition task.
- Unsupported metrics remain N/A. Analyzer versus RPC latency cannot support
  a speed ranking. No sanitizer, browser-blocking, independent-test or production
  conclusion follows from these rates.
- Stored bootstrap interval values were not independently recomputed in this
  bounded audit. The protocol's point estimates and paired counts suffice for
  the requested figure; do not label stored separate family/expression resamples
  as crossed-cluster population confidence or use them for an unreviewed formal
  significance claim. This is an explicit coverage limit, not an instruction to
  rerun models or add fitting/test gates.

Suggested caption: *Configured Presidio recognizer and six PriVoke product
packages on the same 1,560 reused AU3 cases (810 contextually sensitive, 750
clean). Presidio detects native entities at threshold .5; both systems are scored
against the frozen contextual binary target. Labels are assistant-provisional;
this is a recognizer reference with different task semantics, not an independent
privacy-classifier ranking. PriVoke values are first-pass full-cascade outcomes.*

Writes cease after this review handoff. No owned inference processes, servers,
Git changes or worktrees require cleanup. The ignored report is retained for
root to integrate into tracked research evidence; no commit is owned by reviewer.

## Instruction and ownership checkpoint

Unchanged authoritative owners were loaded in PAPER14-COMPARATORS: repository
AGENTS.md and under `D:/Git Repositories/Agent-Custom-Workflow/`, `AGENTS.md`,
leaf/critic/research/data-analysis workflows/profile, coordination, validation,
Git guide. Missing legacy C: workflow link is already reported to parent; D:
replacement is loaded. No children or auxiliary output paths are owned. Parent
will integrate accepted evidence into tracked research artifacts and manuscript.
