# Scratch binary-presence trainer boundary review v2

Date: 2026-10-04. Read-only follow-up to [V1](scratch-presence-training-boundary-review-v1.md), which reported the constructor's ability to self-attest caller-provided arrays. Reviewed commit `b25d996f44f8e6852f34e00473fff08a0b4e3340` in `D:\Git Worktrees\dataset-expansion\Privoke-Research-Project` (clean branch `codex/scratch-presence-training`). Shared dependency checkout was clean at `b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5`; runtime dependency checkout was clean at `58282147430d48f0098f20ce16987fcb7b214825`. No source or Git state was changed. No actual dataset, model artifact, fit, Docker image, catalog or inference was accessed.

## Decision

**CLEAR for the V1 constructor/provenance finding.** The constructor now recomputes the fixed-seed canonical initialization for the validated profile and requires the supplied parameter fingerprint to equal it. If a commitment is supplied, it must also equal that canonical fingerprint; if omitted, the trainer stores the canonical value. A caller can no longer pass altered or alternate-seed tensors and mint a matching commitment through this constructor.

This clears that bounded Python mechanics issue only. It is not a numerical-parity signoff, actual-fit authorization, artifact-release attestation, serving/Docker integration review, or scientific-quality result.

## Changed checkpoint and tests

Pinned Git blob IDs at `b25d996f44f8e6852f34e00473fff08a0b4e3340`:

- `evaluation/privoke_eval/in_house_presence_training.py` — `56cf8b515c47e880c07ee1e796119fed9f089cc5`
- `evaluation/tests/test_in_house_presence_training.py` — `c35fbfff762904071e58adb8312acb6c7b689296`
- `evaluation/Dockerfile.training` — `fc8b9d5e291940d6358eabbed64c3c96c42c400f`

The new regression test checks all three profiles, changes both an encoder tensor and the scalar head tensor, then confirms rejection when the commitment is omitted, self-consistently recomputed from the altered data, or left at the canonical hash. It also constructs a second initialization from a different RNG seed and confirms rejection even when that foreign state supplies its own matching fingerprint. Existing positive tests still create both training modes from the canonical initializer.

## Validation

- Passed: `evaluation/tests/test_in_house_presence_training.py` — **10 tests passed** with NumPy/PyTorch installed and the exact shared/runtime dependency checkouts above.
- Passed: source diff confirms the constructor recomputes canonical state and validates both supplied arrays and an optional commitment against its fixed fingerprint; the regression test covers omitted and forged commitments and all profiles.
- Not run: Docker build/tests, data loading, real fitting, Go/server, catalog, live inference, and deployment/resource evaluation. Numerical parity is under a separate review. No performance or label-quality conclusion is made.
