# Scratch binary-presence trainer boundary review v1

Date: 2026-10-04. Read-only audit of commit `9a922a36d4442b8f8fe65622589cf84a6b80a1cc` in `D:\Git Worktrees\dataset-expansion\Privoke-Research-Project` (branch `codex/scratch-presence-training`). Source was read from the pinned commit/worktree; no source or Git state was changed. Dependency contracts referenced the shared Python checkpoint `b1ece5b5` and runtime checkpoint `582821` specified by the manager. All execution below used only the four fixed synthetic strings and binary labels embedded in the test file or a local synthetic array probe. No training corpus, published model artifact, Docker image, catalog or real fit was accessed.

## Decision

**BLOCK on one trainer-boundary/provenance issue.** `ScratchPresenceTrainer.__init__` accepts any finite, correctly shaped float32 tensor mapping. If `initialization_sha256` is omitted (it is optional), the constructor fingerprints those caller-provided tensors and stores that fingerprint as `self.initialization_sha256`. `build_artifact` then records the value as metadata `initialization_sha256` and validates the artifact structurally; it does not compare the tensors to `_encoder_initialization(profile)` or otherwise establish that the initial state came from the pinned random initializer.

I reproduced this with a synthetic-only probe: start from `create_paired_trainers("efficient")`, copy its exported arrays, change one encoder scalar by `0.25`, and pass the arrays to `ScratchPresenceTrainer(presence_config("efficient", "end_to_end"), arrays)` without a commitment. Construction succeeds and the resulting initialization commitment differs from the canonical factory trainer. No fit step or artifact publication was performed. This means a future caller can bypass the intended no-pretrained/no-bootstrap initialization path and have the altered state self-attested as its initialization. Before using this API for an offline release fit, restrict construction to the fixed factory path or independently verify the full canonical seed-derived initialization and bind the supplied tensors to it. Keep artifact schema validation distinct from that provenance check.

The rest of the reviewed mechanics boundary had no additional material finding. This is not a numerical parity signoff; the specialist review owns that scope. It does not certify data preparation, fit selection, serving, Docker integration or scientific quality.

## Reviewed files and evidence

Pinned Git blob IDs:

- `evaluation/privoke_eval/in_house_presence_training.py` — `789bdcfa1f090b8b2339618e2ed4fcd68d904adb`
- `evaluation/tests/test_in_house_presence_training.py` — `d912f0fac74d344540f6d341f492a579eba42394`
- `evaluation/Dockerfile.training` — `fc8b9d5e291940d6358eabbed64c3c96c42c400f`

I read the frozen study plan and training README, the scratch binary design/addendum/independent review, and the contextual trainer/initializer references. The plan remains DRAFT; this review does not authorize fitting.

Positive checks in the trainer/tests:

- The ordinary creation path seeds NumPy with fixed seed `12102026`, uses the existing random encoder initializer, draws one nonzero binary head, and creates H/F trainers from independent copies and optimizer instances. Tests compare both encoder states to the original initializer, the H/F head, object storage, and optimizer ownership.
- The training target interface accepts only exact Python `bool` labels; `None`, integers, NumPy booleans and strings are rejected. Token batch construction caps batch size at 16 and runtime context, checks CPU/tensor dtypes, leading real token ID zero, padding mask contiguity and zero-valued padding.
- Head-only mode freezes every encoder parameter; full mode enables all parameters. The tests check real head/encoder updates, global gradient clipping, finite differences, every full-mode tensor receiving finite nonzero gradients, and NumPy/Torch output parity. The latter is noted, not independently re-audited as the specialist owns numerical acceptance.
- A step checks existing optimizer state and gradient/parameter/state finiteness. On an optimizer exception or non-finite post-step parameter/state, it restores parameter tensors and the populated optimizer state; tests compare both bytewise/recursively. No successful-step increment occurs before the post-step checks pass.
- Export returns copies, preserves float32 values without the shared updater's eight-decimal rounding, emits a closed scratch artifact with mode-specific flags and hashes, then runs schema/checksum validation. The builder takes only identity/digest metadata and does no file I/O. This establishes syntax and internal tensor commitments, not the truth of source or initialization provenance.
- Dockerfile changes add only the encoder, binary trainer and its test to the existing synthetic mechanics image and extend the test glob. No new package, corpus, model-weight or data mount was added by this commit.

## Validation

- Passed: pinned `evaluation/tests/test_in_house_presence_training.py` — **9 tests passed** on the host using the specified shared/runtime source roots and installed NumPy/PyTorch dependencies.
- Passed: separate synthetic initialization-injection probe described above; it demonstrates the finding without reading model files or using real examples.
- Not run: Docker build/test, actual fitting, data loading, Go/server tests, live inference, catalog operations, or performance evaluation. The base protocol's broader requirements remain gates and are outside this mechanics audit.

