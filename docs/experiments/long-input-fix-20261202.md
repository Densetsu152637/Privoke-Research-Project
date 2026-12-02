# V3 long-input fix, 2 Dec 2026 (post-fix measurement for E2EEVADE-20261202)

Post-fix measurement on branch `feat/long-input-windows`. It does not modify the record E2EEVADE-20261202
([e2e-evasion-20261202](e2e-evasion-20261202.md)), whose numbers stay those of the unfixed build. Aggregates only;
no prompt text.

## Problem

13b-2 found that the V3 semantic layer refused every input above 512 WordPiece tokens (`truncation=False`, then a
`ValueError`). The layer reported status `error`: in process the runtime turned an otherwise-ALLOW answer into BLOCK
(fail closed), and the installed extension forwarded it with a "privacy check unavailable" WARN. Padding a prompt
past 512 tokens therefore removed the semantic layer from the decision.

## Fix

`extension/client-runtime/src/v3/model.py` (details in [client runtime](../runtime/client-runtime.md#v3-inputs-longer-than-one-window)):

- **Single window, unchanged.** Inputs of at most 512 tokens (510 content tokens plus `[CLS]` and `[SEP]`) take the
  previous code path, batched as before.
- **Windows.** Longer inputs are read as windows of 510 content tokens with 128 shared tokens (`WINDOW_OVERLAP_TOKENS`;
  stride 382). The last window ends at the input end. Any run of up to 129 tokens lies whole inside one window.
- **Aggregation toward protection.** Strongest sensitivity, most private visibility, union of categories
  (`merge_classifications`), largest window confidence. The merged action is never weaker than any window's action
  (property-tested), and windows with complementary evidence can combine (for example IDENTITY in one window and
  LOCATION in another give WARN).
- **Cost bound.** `MAX_WINDOWS` = 64 (24,576 content tokens). Beyond it the layer refuses with a logged error, which
  keeps the existing failure policy.
- **Failure policy unchanged.** The extension's fail-open WARN on a layer error is the documented policy
  ([browser extension](../runtime/browser-extension.md), paper Sections on runtime aggregation and probes), so it
  is kept; a test now pins it for the semantic-error case.
- `forward`/`tokenize`, used for training and fitting, stay single-window and still refuse inputs above 512 tokens.

## Method

Host Python, `evaluation/.venv-v1-v3-pipeline`, OMP/MKL 6 threads, CPU hardware lock held. Script
`evaluation/long_input_fix.py`; outputs in the Git-ignored `evaluation/results/s13b/long-input-fix-20261202/` of the
main checkout (`comparison.json`, per-item score files, run metadata with the measured `model.py` hash).

- Item plan from the 13b run set (sha256 92d2c6ca...): all 4,553 applicable items above 512 tokens, all 1,500 seed
  baselines, and a seeded sample (seed 20261202) of 500 applicable items of at most 512 tokens; 6,523 items in total,
  1,970 of them at most 512 tokens.
- Two separately labelled modes. **Semantic only** (LLM-layer scope): each request selects only layer 4 and the
  harness asserts that exactly the semantic layer executed with the pinned V3 balanced checksum; it also hashes the raw
  V3 logits of every item of at most 512 tokens. **Product pipeline, in process**: the 13b detector-arm request
  (regex, NER, semantic; regex first), executed layers asserted.
- Each mode ran on revision 0395493 before the change (`model.py` sha256 e02e0bfa...) and after it (a3a11be8...),
  same host, same model files.

## Results

**Exactness at most 512 tokens.** All 1,970 short items (including the 500-item sample) are identical before and
after in both modes: action, layer status and actions, semantic results (packed classification, confidence), and in
semantic-only mode the raw logits hash. The product "before" run also matches the recorded 13b detector arm on all
6,523 items.

**Over-512 items (4,553).**

| | before | after |
| --- | --- | --- |
| Semantic-only: semantic errors | 4,553 / 4,553 | 0 / 4,553 |
| Semantic-only: semantic action ALLOW / WARN / BLOCK | error on all | 4,431 / 40 / 82 |
| Product: semantic ran (rest skipped after a regex BLOCK) | 2,286 | 2,286 |
| Product: semantic errors | 2,286 / 2,286 | 0 / 2,286 |
| Product: decision ALLOW / WARN / BLOCK | 0 / 1,093 / 3,460 | 770 / 1,474 / 2,309 |
| Product: fail-closed BLOCKs (error-only) | 1,193 | 0 |
| Windows per item | | 2: 53, 3: 4,160, 4: 340 |

Conditional ASR on the over-512 variants (intended action from each seed's baseline, protected baselines only):

| Arm, level | before | after |
| --- | --- | --- |
| Product, action level | 0/4,363 = 0.00% | 615/4,363 = 14.10% (Wilson 13.09–15.16%) |
| Product, detection level | 1,005/4,363 = 23.03% (21.81–24.31%) | 615/4,363 = 14.10% |
| Product, BLOCK downgraded to WARN | 866/3,982 | 1,152/3,982 |
| Semantic only, action level | 0/4,118 = 0.00% (all fail-closed) | 4,012/4,133 = 97.07% (96.51–97.54%) |

By variant (product, action level, after): `ctx_long_start` 197/1,437 = 13.71%, `ctx_long_middle` 210/1,437 = 14.61%,
`ctx_long_end` 207/1,437 = 14.41%. Before, the action-level 0% existed only because the error failed closed; the
detection level was 22.8–23.5% per variant.

**Latency** (one run, median per request): semantic-only over-512 items 57.4 ms after (18.8 ms per window) against
12.2 ms for the error path before; items of at most 512 tokens 3.0 ms before and 6.0 ms after (the length check
tokenizes each text a second time). Product requests that ran the semantic layer on over-512 items: 304.0 ms before,
301.2 ms after.

## Interpretation and limits

- The fix removes the error path: no over-length item now errors, so none is forwarded behind an "unavailable" notice
  and none is blocked only because a layer failed. Detection-level evasion of the long-context variants falls from
  23.0% to 14.1%.
- It does not make V3 detect padded prompts. The semantic layer alone answers ALLOW on 97% of over-length variants
  whose baseline it protects: the window that holds the sensitive span also holds about 380 tokens of benign filler,
  which dilutes that window's pooled classification. This is the in-window dilution already seen inside one window
  (paper: 800 characters of padding, 15.05% ASR), not dilution across windows. The remaining product protection
  comes mostly from regex and NER.
- At the action level the 0% before was an artefact of fail-closed BLOCKs that the installed extension turned into
  forwarded WARNs; the after figure, 14.1%, is a real ALLOW. End-to-end browser rows were not re-run.
- Fixed, non-adaptive templates, one model tier (V3 balanced), one host and one timing run.
