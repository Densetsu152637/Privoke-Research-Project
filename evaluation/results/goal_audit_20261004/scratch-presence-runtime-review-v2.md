# Scratch-presence runtime correction review v2

Date: 2026-10-04. Read-only follow-up to `scratch-presence-runtime-review-v1.md`. Reviewed only the two prior corrections at commit `bc2912c7682ecd7db0ad7f13ee48ffac31327887` in `D:\Git Worktrees\text-representation-control\Privoke-Research-Project` (clean branch `codex/scratch-presence-runtime`), relative to parent `58282147430d48f0098f20ce16987fcb7b214825`. No source, Git, Docker, data, model or final-test state was changed or accessed.

## Decision

**CLEAR for the two V1 runtime corrections, by source and regression-test inspection.** This is a scoped code recheck, not an actual generated-wire suite rerun or full runtime re-review. Root previously reported the baseline integrated Docker suite at 129/131 passing, with the two failures described in V1. This review does not claim the updated full suite passed; root's generated-wire rerun remains the integration gate.

## Findings checked

1. **Sparse dispatch call compatibility:** `StreamedModelCache.annotation_presence_model_for_streamer` now calls the legacy sparse path as `presence_model_for_streamer(streamer)` when refresh is false, preserving the previous positional-only interception and default call shape. It forwards `force_refresh=True` only for explicit refresh. Scratch-ID dispatch remains in the separate scratch cache path. The added test uses a positional-only delegate for the default path and asserts the explicit keyword on refresh.
2. **Stale-ID validation message:** the old assertion for “three supported” IDs is now the truthful phrase “supported presence model”, matching the error emitted by `_semantic_presence_gate` for an unlisted presence ID. Unknown IDs remain rejected; the correction does not relax validation.

Only these two paths differ from the parent:

- `extension/client-runtime/src/LLM/privoke/streamed_model.py` — blob `84ed9b5db77fc814ee80dc6817f2c75f44dcbf86`
- `extension/client-runtime/test/test_semantic_presence_gate.py` — blob `bc441d0332659ae3432697a46e547b97be95e539`

The original timer/mock regression test `extension/client-runtime/test/test_presence_runtime.py` is unchanged by the correction. The focused test is inside a class gated on generated protobuf availability.

## Checks and limits

- Passed: AST parse of both changed files.
- Passed: `git diff --check` for `58282147430d48f0098f20ce16987fcb7b214825..bc2912c7682ecd7db0ad7f13ee48ffac31327887`.
- Not run: affected Python runtime tests. The host lacks `grpc`; the semantic-gate module also prepends this worktree's local `shared/python`, which does not contain `privoke_model.scratch_presence`. I did not stub or fake generated gRPC/protobuf modules. Actual generated-wire verification remains for root's test image.
- No broader review was repeated. V1's other ten-path review remains the prior checkpoint's evidence; no new full-runtime pass or numerical/binary-trainer parity conclusion is made.
