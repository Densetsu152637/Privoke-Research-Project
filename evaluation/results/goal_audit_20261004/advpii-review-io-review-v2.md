# AdvPIIBench review-preparation IO independent review, v2

**BLOCK only on the new real-Arrow test fixture; the three v1 production-boundary findings are resolved on focused source/synthetic evidence.** Reviewed stable commit `2d1cb859897c37ef15b8ef462cc03e937f275a0f`, branch `codex/advpii-review-io`, worktree `D:/Git Worktrees/dataset-expansion/Privoke-Research-Project`; checkout clean at review checkpoint. Prior v1 receipt SHA `d3c8f9c3245eb6e958dadf4e847263e25056f0cbb490d81b0b19eb1f528433ee`.

Read the full affected three-file source/test changes with unchanged accepted IO design and frozen native/grouping/review/protection contracts. No actual datasets, Parquet bytes, private protected artifact/key sets, packages, labels, model data, locked data, network, Docker or Git/source mutations were accessed. All IO probes used synthetic temporary files and mocked readers/validators.

Canonical LF SHA-256 commitments:

- `evaluation/privoke_eval/advpii_review_io.py`: `60ba11d62bbbb142a9b713b9297b48353d85a1e76e7f205cf6ea5d55c0c2ff8d`.
- `evaluation/prepare-advpii-review.py`: `523c81dcab3e9e37b863d56a8b3327be6ce3106564d16264fbb3a408f42790a3`.
- `evaluation/tests/test_advpii_review_io.py`: `49b8de4708d52e83bae7b23829cb4098ccaf9a878bafca6649bb82a7621c8c5d`.

## Remaining locatable blocker

`test_real_pyarrow_schema_guard_when_available` constructs both good and UID-negative schemas with `attack_target nullable=False` (`tests/test_advpii_review_io.py:416,422`). The frozen validator requires `attack.nullable=True` (`privoke_eval/advpii_native.py:212`: it rejects `not attack.nullable`). Therefore the supposed-good schema will fail before the test reaches the intentional UID-int64 rejection when PyArrow is installed. Change those two fixture fields to the actual pinned nullable=True; keep the UID-int64 negative. This is an exact source-contract discrepancy, not a claim of having run PyArrow or a speculative platform issue. Do not alter the frozen native validator or source schema to satisfy a synthetic fixture.

## Resolved production findings and independent probes

1. Output validation/creation is now inside the sanitized top-level boundary. Actual CLI tests for missing parent and existing output return1 with empty stdout/stderr; prior sentinel bytes remain unchanged. No failure file is attempted outside a newly approved output directory. Directory-symlink behavior remains a mandatory Linux test because host privileges prevented that check.

2. `_iter_rows` now calls `validate_arrow_schema(batch.schema)` before `to_pylist` and native parsing. The synthetic rejection test proves neither conversion nor parser executes after a bad batch schema. File-level schema and count guards still precede batches; duplicate UID rejection remains across batches.

3. `_capture_inputs` independently captures seven bounded local inputs into a private temporary directory before validators and row parsing. Frozen validators and the reader consume these same captured files. Trusted receipt/pin raw hashes, audit digest, protocol/rubric canonical-LF digests, full Parquet digest and returned protected artifact/receipt/union/key correspondence are explicitly compared with captured identities. The adapter independently reconstructs actual artifact key sets and binds their digest, rather than trusting a metadata string for separately supplied keys. Original paths are rechecked before reader opening, before iteration, after the scan and immediately before private serialization, and actual code pins are rechecked after scanning.

Independent actual prepare_review_pool probes (using real boundary code, mocked validation only for synthetic source commitments):

| Synthetic event | Status | Reader calls | Rows converted | Completion manifest | Snapshots cleaned |
| --- | ---: | ---: | --- | --- | --- |
| Original artifact replaced before protection validation | 1 | 0 | false | absent | yes |
| Original artifact replaced after protection validation | 1 | 0 | false | absent | yes |
| Original receipt replaced after reader opens | 1 | 1 | false | absent | yes |
| Validator returns foreign key sets | 1 | 0 | false | absent | yes |
| Validator returns wrong artifact hash metadata | 1 | 0 | false | absent | yes |
| Matched synthetic success | 0 | 1 | true | present | yes |

The existing successful synthetic bridge test still proves all source members remain in closure and a protection collision on an excluded intermediate member suppresses the entire component. Unknown native rows never become broad labels. Private package/map/public-safe manifest field separation and no-replace completion behavior are unchanged.

## Checks and unrun gates

New-only host suite: **17 tests executed:15 passed,2 skipped,0 failures/errors**, `C:/Python313/python.exe -B`. Skips are PyArrow unavailable and Windows directory-symlink privileges; neither counts as passed. Stable correction diff --check passed. The six additional probes above are independently reported, not included as suite tests. No dependency installation occurred.

After the two-line test correction and focused final review, root must run strict Docker with real PyArrow and Linux symlink behavior before source operation. Host-managed ACLs/private temporary storage, source Git identity, image/source raw pins and actual trusted inputs remain operator gates. This focused review does not certify actual source eligibility, protection coverage, observed pool size, labels, allocation or fitting permission. The existing historical union also does not contain the separately proposed contextual-fixture addon; any prospective amendment must supply that reviewed additive contract explicitly before packages.

Retained configured Specialist/medium under balanced ceiling; actual token telemetry unavailable. Writes stop at this receipt pending the sole writer's narrow test repair.
