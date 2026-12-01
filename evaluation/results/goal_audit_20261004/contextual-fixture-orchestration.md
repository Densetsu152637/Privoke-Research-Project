# Secondary contextual fixture orchestration

Read-only design, 2026-10-04. Stable controller reviewed via Git object
`ce8c8b607aa292a05317ee65e9091c6ba48c8f2c`; mutable writer files were not used as
controller evidence. This is an adapter proposal, not implementation or live
execution. The controller's pending hardening/review must finish first.

## Smallest adapter

Extend the existing controller, owned by its current writer, with a secondary
fixture mode taking `--completed-controller-output` and fresh `--output`. Resolve
its nested `cascade-evidence` scorer root and validate both the completed
controller manifest and nested `study-manifest.json`. Reuse its
catalog-session lifecycle, checked installs, identity probes, named evaluator
jobs, exact backups/restoration, image checks and durable attempt records.
Do not create a separate controller that copies its cleanup/finally logic.

Factor or parameterize only the protected sequence's **phase plan/pair dispatch**:
primary mode stays unchanged; secondary mode runs original efficient/balanced/
quality, restores the selected prior contextual artifact, then current efficient/
balanced/quality and restores again. The same outer lifecycle restores all four
prior artifact byte hashes. Add `DockerBackend.run_fixture_stage` to build the
existing regression CLI and reuse the hardened `_job` lifecycle. Give `_job` an
explicit result directory and report validator callback: fixture reports use
`study_binding`, not the primary report's `binding`, and have no `stage` field.
Do not reinterpret those fields or pretend this is a primary calibration stage.

`_run_group` needs a bounded dispatch/expected-outcome adapter so fixture-ineligible
choices skip installs/probes consistently and still produce the existing caller's
`skipped_ineligible` record. No generic arbitrary-command extension is needed.
The existing allowlist remains the two fixed contextual checksums and original
three presence-profile bases; no new external-data profile enters this study.

## Preflight and binding

Require the primary controller manifest to be complete with exact restoration
verified, all six fixed development outcomes terminal, and no unknown jobs or
mutations. The regression caller's `frozen_study` must verify all six collections,
selection hashes, and live validation parity or ineligible skips against the
pinned validation968 file. Its recalculation is **integrity replay of frozen
choices**, not threshold selection or a new calibration output.

Bind the immutable primary manifest/selection and raw evidence hashes separately
from the secondary execution revision, controller/caller/helper SHA and actual
evaluator Image ID. A later secondary source checkpoint is acceptable; do not
rewrite the primary binding to the new source or call `make_binding` on it as if
it were a new primary study. Runtime Image ID, both semantic artifact identities,
all presence artifacts/fingerprints and thresholds must equal the primary binding.
The evaluator Image ID must also remain the same for this fixed experiment;
changing it would require an explicit future protocol amendment. The existing
regression caller checks runtime-image equality and records its secondary
source/evaluator separately; the wrapper must enforce evaluator-image equality.
Compare host/Linux artifact paths by their
existing validated path mapping and byte identities, never by rewriting receipts.

Freeze the support copies before any fixture RPC: 48 cases (24 controls,
17 disclosures, 7 ambiguous), 12 families, 4 explicit visibility hints. Require
review status and fixture/rubric SHA bindings; professor confirmation remains
pending. Expected support hashes are fixture `d6c7d5d…27a17`, rubric
`30ce98db…e6d56`, review copy `ed298478…1fb42`; use their full recorded values.
Archive the exact review/copy-provenance bytes and selection digest in the
secondary output. Raw case/result evidence remains restricted under ignored
`evaluation/results`; do not print raw prompts or payloads to host logs.

## Pair invocation

For each pair, the adapter invokes a named detached Compose evaluator job with
the same ordered four Compose files and this exact existing CLI argument shape:

```text
python /workspace/evaluation/evaluate-contextual-regressions.py
  --study-root /workspace/evaluation/results/contextual_cascade_20261004_v1/cascade-evidence
  --validation-file /workspace/evaluation/results/representation_20261004_v3/prepared/validation.jsonl
  --case-file /workspace/evaluation/results/contextual_cascade_20261004_support/fixture.jsonl
  --rubric-file /workspace/evaluation/results/contextual_cascade_20261004_support/rubric.md
  --fixture-review-file /workspace/evaluation/results/contextual_cascade_20261004_support/fixture-review.json
  --output-dir /workspace/evaluation/results/FRESH_SECONDARY/pairs/CONTROL-PROFILE
  --control original|current --profile efficient|balanced|quality
  --source-revision SECONDARY_EXECUTION_SHA
  --runtime-image-id PRIMARY_RUNTIME_IMAGE_ID
  --evaluator-image-id PRIMARY_INSPECTED_EVALUATOR_IMAGE_ID
  --target client-runtime:50054
```

The caller derives the decision threshold from the frozen selection. It supplies
the same `visibility_hint` to ordinary/gated calls only for the four explicit
cases, never expected visibility as input. Eligible pairs produce 48 rows and
96 raw RPC records; skipped pairs produce binding/skip evidence without RPCs.
Validate report identity, selection/fixture/review hashes, rows, raw file hashes,
request IDs, zero errors and expected eligible/skip outcome before recording
completion. Maximum six-pair fixture RPC count is 576, not a new sample or fit.

## Ownership, tests and stopping

Prefer the current controller writer's existing two source/test paths for the
adapter; serialize that work after hardening. The scorer need not change unless
a stable review finds a concrete evidence-validation defect.

Test no secondary execution before complete/restored core and all-six parity;
unchanged primary receipt hashes across a new secondary source checkpoint;
exact six-pair order/eligibility; correct CLI paths and four hints; skipped pairs
without inference; reused-output/hash/image/model rejection; corrupted/raw
evidence rejection; and job failure/timeout with the **same** restoration and
unknown-publication behavior as the primary lifecycle. No tests should duplicate
the scorer's label or policy implementation.

Stop on missing/tampered prerequisites, model/image/cache mismatch, runtime error,
unknown job/publication or failed restoration. Preserve partial evidence and
report restoration blocked until quiescence is proven. Do not retry with new
thresholds or choose a model from fixture scores. A private WARN/BLOCK loss is a
substantive provisional safety finding: expose it and withhold default promotion;
it does not justify tuning or hiding remaining fixed comparisons. Controls score
actual allowed actions, not category presence; ambiguous cases remain excluded
from primary denominators. No final partition or new training is involved.

Checks performed: source/receipt review only. No Docker/model/data mutation or
source edits. Actual worker token telemetry is unavailable.
