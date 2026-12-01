# Scratch-presence Python checkpoint review v1

Date: 2026-10-04. Review type: read-only independent Python contract review. Reviewed immutable source checkpoint `3c30a4f8f85cf8bd317151d29592e9661644a928` from `D:\Git Worktrees\cascade-runtime-docs\Privoke-Research-Project` by `git show`/`git archive`; the worktree itself has later uncommitted edits, which were not reviewed. No source or Git state was changed. Only synthetic fixture/test data was used.

## Decision

**BLOCK for acceptance, solely for the already-known artifact-size ordering issue.** `shared/python/privoke_model/artifact.py::load_artifact` calls `Path.read_text()` and `json.loads()` before checking `MAX_ARTIFACT_BYTES`; the scratch-specific size test also follows those operations. A file larger than the cap is therefore fully read and parsed before rejection. The limit must be enforced on bounded raw bytes before decode/JSON parsing. This is an input-resource-boundary defect, not a schema or signature bypass finding. I did not alter the source.

I found no additional material defect in the reviewed Python schema/provenance behavior at this checkpoint. This decision covers Python only; it does not certify the Go implementation or integration/runtime behavior.

## Reviewed source and contract

The pinned source blobs were:

- `shared/python/privoke_model/artifact.py` — `c2a290091c265d0e78695f5eeb0d1be442630338`
- `shared/python/privoke_model/scratch_presence.py` — `e6e67900b039e0b90bf335f22c3a0a50b00ec193`
- `shared/python/tests/test_scratch_presence.py` — `6e1389861f7b78c4f21a357b22ec27fb5fee07dc`
- `shared/python/tests/fixtures/scratch-presence-efficient.json` — `f63d5eba098b07d1c37e52154971b47a9825e826`

I compared the validators with the scratch binary architecture design, its numerical/stream addendum, and the independent review in `evaluation/results/goal_audit_20261004/in-house-binary-architecture-{design,addendum,review}-v1.md`. The reviewed contract is explicitly prospective and does not constitute fit or catalog authorization.

The Python checks enforce the six exact profile/mode IDs; closed artifact/config/tensor/metadata schemas; fixed profile dimensions, task and architecture; positive int64 timestamp; epoch/version correspondence; ASCII and canonical provenance fields; bounded training-step/seed/route values; exact tensor inventory/shapes and mode-specific boolean trainability flags; and finite values exactly representable as float32. The generic artifact validator also enforces the total parameter cap and checksum. The scratch branch additionally blocks online parameter updates.

Raw duplicate JSON members are detected for scratch artifacts before typed validation: discriminator detection examines root member pairs, then the scratch parse rejects duplicate keys recursively. This prevents a duplicate architecture/model ID or nested tensor/config key from being hidden by the normal last-key-wins JSON mapping. The explicit-ID plus architecture discriminator also keeps scratch validation active when either declared discriminator is present. Stream metadata uses a duplicate-aware bounded config parse and checks exact mode, derived declarations, sorted trainable manifest, checksums and service identity.

The parameter fingerprint intentionally covers tensors/shapes, while the artifact checksum also binds metadata/provenance. The synthetic test verifies that changing provenance while keeping tensors fixed preserves the parameter fingerprint but changes the artifact checksum; that is consistent with the contract rather than a provenance omission.

## Checks

- Passed: `python -m unittest discover -s <temporary pinned shared/python/tests> -p test_scratch_presence.py -v` — 7 tests passed. The test tree was extracted from the immutable commit into a temporary directory; `PYTHONPATH` pointed only to that extracted pinned Python package.
- Passed: tests exercise six profile/mode variants, closed-field/type and mode-flag rejection, malformed/duplicate raw JSON, oversized artifact rejection, checksum rejection, float32 and Unicode boundaries (including a very large integer), stream metadata/config constraints, offline-update rejection, provenance-versus-fingerprint behavior, and the shared synthetic fixture.
- Not run: Go tests, runtime/server tests, Docker, fit, catalog operations, and any actual model/data evaluation. No real artifacts or protected data were opened.

## Required follow-up

Move the raw-byte cap check ahead of file decoding and JSON parsing, with a bounded read that can detect over-limit input without allocating the entire file. Preserve the existing duplicate-member protections and add tests for the boundary size and oversized input. Re-review the changed loader before treating Python artifact loading as cleared.
