# Reconstruction and dual allocation handoff v1

Objective: additive genuine complete-source reconstruction and authentic dual-review allocation. No frozen helper changes, candidate/protected/prompt reads, dataset execution, Docker/network/model access, commits or pushes.

Ownership: execution worker /root/reconstruct_allocate; immediate manager /root. Balanced/Specialist; configured gpt-6.1-sol medium. Workspace D:/Git Worktrees/dual-review-allocation/Privoke-Research-Project; detached base 535db094309d71bf163f067fa36cb1756011ac9e. Four untracked additive files only. Writes stopped for review/integration.

## Source commitments

- `evaluation/privoke_eval/in_house_review_reconstruction.py`: `53ccc9e79d836a312291922bda9a3f09cda1ea90eb1eb445d26f29f7f62b9a7a`
- `evaluation/privoke_eval/in_house_dual_allocation.py`: `0b077b28c40ef9c7012a585ea5fd6c884f842fcf814875a056a04302bada3b45`
- `evaluation/tests/test_in_house_review_reconstruction.py`: `1df7822cc9c700868f3abe2c74346c573dcdff24df95c235d840f4168027dc6a`
- `evaluation/tests/test_in_house_dual_allocation.py`: `258523ef85965de742e11173b18ff65ec6a82f02bed2b07b6dcd2fa4b41f7294`

Frozen eleven execution pins and source revision stay separate from new adapter commitments. Do not rewrite preparation manifests or old pin manifests.

## Public interfaces

`reconstruct_in_house_review_pool(paths, trust=original_preparation_trust, published_trust=PublishedPreparationTrust(...), source_root=...)` returns the actual validated InHouseReviewPool after full source replay. PublishedPreparationTrust supplies externally authorized raw hashes for manifest.json, review-packages.jsonl and private-review-map.jsonl; the separate reconstruction source raw hash; and externally frozen exact source_rows/pool_size/graph_components/assignable_rows counts. The API does not infer these external commitments from publication files. Original trust retains twelve inputs, eleven code roles, design and protection bindings. Reconstruction uses captured inputs, combined protection preflight, parser execution guards, actual full scan, full graph and actual pool builder; compares all three complete producer byte payloads. It writes only private temporary captured-input snapshots. Publication is read-only under held no-follow root/evaluation/results/output and file descriptors; rechecks inode/device/type, uid, 0700/0600, nlink, raw bytes and unexpected entries. POSIX required.

`allocate_dual_reviewed_components(pool, first_envelope_bytes, second_envelope_bytes, source_root=..., preparation_trust=..., expected_adapter_raw_sha256=..., expected_consumer_raw_sha256=..., trusted_bindings=..., expected_preparation_identity=..., expected_first_reviewer_id=..., expected_second_reviewer_id=..., expected_first_raw_sha256=..., expected_second_raw_sha256=...)` returns (AllocationResult, genuine DualReviewResult). Pool must come from the reconstruction gate; the allocator itself verifies in-house pool validity during the real dual consumer. It reattests original code and separate allocation/dual-consumer source pins around consumption/allocation. No caller consensus object, fake single-review response, manufactured ValidatedReview, monkeypatch or generated runtime allocator. Private _allocate_consensus receives actual DualReviewRecord mapping. Every statement after frozen initial response validation is copied literally and checked by AST. External review assignment/raw commitments remain caller authority; no human truth claim.

## Validation at current file hashes

- python -B -m unittest discover -s evaluation/tests -p test_in_house_review_reconstruction.py -v: 8 tests, pass, 2 POSIX skips on Windows. Actual native parser/schema/row iteration/span/full graph/pool run on synthetic Arrow interface. Exact full producer byte parity, incomplete scan, combined protection mutation, full-public-gate map/package/manifest/count mutation, live-source globals drift and Windows platform gate verified. POSIX held-publication tests include same-inode content, permissions, links, file replacement, ancestor rename and extra entries.
- python -B -m unittest discover -s evaluation/tests -p test_in_house_dual_allocation.py -v: 8 tests, pass, no skips. Literal source AST equality, live module attestation, 9000-row genuine synthetic quotas/floors/fill/overshoot and exact legacy allocation equality; deterministic shortages, raw/reviewer validation, uncertain/category disagreement, native-negative present exclusion and complete-source/full-graph requirements.
- Frozen regressions: test_advpii_review.py 11 pass; test_in_house_advpii_review*.py 41 pass with 8 POSIX skips; test_in_house_dual_review.py 5 pass. Host Python 3.13.
- All four sources compiled in memory and checked for trailing whitespace. git diff --check clean (untracked additions separately checked); git status shows only four owned untracked files. No commits.

## Remaining gates

Root owns Linux Docker and independent review. Run the two new suites on the final file hashes in a POSIX container; Windows skips are not Linux passing evidence. Then integrate only reviewed four paths and rerun affected integrated checks. No genuine published/source reconstruction, annotation, allocation, quota-feasibility claim or fit occurred. External actual preparation counts should be carried from frozen evidence, not synthetic tests. Worker token telemetry is unavailable; do not estimate it.
