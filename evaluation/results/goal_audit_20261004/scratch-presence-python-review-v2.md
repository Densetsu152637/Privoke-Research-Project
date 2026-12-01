# Scratch-presence Python fix review v2

**Decision: CLEAR for the reviewed Python fix only.** The oversized-input parser-order defect is corrected at source checkpoint `124411f4c91eb054e27145d91333108ec6fe4284`. The current worktree tip later advanced to `b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5` for Go formatting; the three reviewed Python blobs are unchanged at that tip. This is not Go, runtime, fit, catalog, or deployment acceptance.

## Evidence reviewed

- Prior Python review: `scratch-presence-python-review-v1.md`, SHA-256 `a4f494b4e22c5d4065be77dbfdf2aa761c5d2279134902f475f87823a6bd1110`.
- Implementation handoff: `scratch-presence-contracts-handoff-v1.md`, SHA-256 `47053a77830cf5a8e0236d592c5c138fad7cfe2ea5eac43d2dce7fbd90bfde20`.
- Source checkpoint: `124411f4c91eb054e27145d91333108ec6fe4284`; current tip `b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5` contains only subsequent Go formatting. At both reviewed/current tips, Python blob IDs match: `artifact.py` `963953ef9eeafb3433e670b58bdb9b13ecdb1c30`, `scratch_presence.py` `d197e2cb3af8bddf1f0dc1ad03227efbc658e08e`, and `test_scratch_presence.py` `217019006690b7e2df7f8d82f564c1124bc79738`.
- Compared the exact Python diff from prior checkpoint `3c30a4f8f85cf8bd317151d29592e9661644a928` to `124411...`: `artifact.py` now opens binary and reads at most `MAX_ARTIFACT_BYTES + 1`, rejects if over the cap, then decodes and invokes JSON parsing. Python test changes add a parser-spy check; scratch schema source is otherwise unchanged from the shared dependency commit.
- Reviewed the accepted scratch binary design/addendum and the source handoff. The new size guard precedes UTF-8 decoding, duplicate-member probes, and all `json.loads` calls. Existing schema, checksum, duplicate-key and trainability/flag checks remain downstream and unchanged.

## Checks

- Focused host suite: `python -B -m unittest discover -s <worktree>/shared/python/tests -p test_scratch_presence.py -v` — 8 tests passed.
- Additional read-spy check using synthetic-only inputs: both an over-limit whitespace file and an over-limit whitespace-prefixed synthetic sparse artifact requested exactly `MAX_ARTIFACT_BYTES + 1` bytes and made zero JSON parser calls.
- Loaded a generated synthetic sparse-presence artifact through `load_artifact`; validation and checksum succeeded. The suite also passed its synthetic old-schema/flags, checksum, duplicate JSON, profile, and stream metadata checks.
- No actual released models, protected data, locked examples, or runtime artifacts were opened. Python compatibility for actual legacy files larger than 8 MiB is therefore unverified; the new global byte ceiling applies to every architecture. The existing constant is also the serialization ceiling, but repository-wide large legacy artifacts were outside this review.
- Go formatting/runtime behavior was not reviewed here. The worktree's current tip reflects an independent Go formatting change; this review makes no Go acceptance claim.

## Conclusion

The reported Python defect is resolved: an input larger than 8 MiB is rejected after only a bounded `MAX + 1` raw read and before decoding/parsing. Python-only acceptance is clear, subject to the stated unverified large-legacy-artifact compatibility boundary and separate Go/runtime review.