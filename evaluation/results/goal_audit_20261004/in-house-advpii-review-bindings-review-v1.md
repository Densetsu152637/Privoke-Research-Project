# Independent in-house AdvPII pure bindings review v1

Verdict: **BLOCK on retained pre-review truth/graph invariant**, at immutable `96b610fbe77c1aa0f66b6f73103dd5cffb0cec84`, base `b9f14c91c1293936b13e6c6f018e574b7bb76211`, branch `codex/in-house-advpii-review-bindings`, clean stable worktree `D:/Git Worktrees/cascade-runtime-docs/Privoke-Research-Project`. Configured reviewer gpt-6.1-sol Specialist/high, balanced ceiling, immediate manager/root. Pure source review only; no actual source/Parquet/fixture/protected keys/model/final/network/Docker/catalog/serving operation. Sole write is this new ignored receipt; author source remains unchanged.

## P2 — validation accepts preassigned truth after construction

New module `build_in_house_review_pool` lines237–238 rejects any retained row with `reviewed_has_pii is not None`, correctly protecting blind preparation. `validate_in_house_review_pool` lines310–325 rebuilds the legacy pool from stored private rows/graph but never repeats this invariant; `InHouseReviewPool.__post_init__` checks recursive immutability and types only. The legacy builder selects by native categories/eligibility, while graph assignability and class counts depend on reviewed_has_pii. Core membership digest commits membership rather than all graph diagnostics. Consequently adding pre-review truth and coherently reclosing the graph can leave all existing core/new/preparation hashes unchanged and pass validation.

Independent actual pure synthetic counterexample: build genuine one-row pool using test fixture; replace its private ParsedNativeRow/GroupingRow with `reviewed_has_pii=True`; recompute its full graph via real build_components with the same actual combined keys; dataclass-replace only `_source_rows` and `_graph`; invoke real public validator against the original trusted bindings. It **accepted**, original preparation identity stayed unchanged and graph assignable_uids changed. This uses no new trust value, source binding, keys, package text, response hash or external preparation identity. A second probe passed that pool through the actual response-envelope validator with the original expected preparation identity and an explicit synthetic uncertain response; it also accepted. Uncertain remained None (good response behavior), but the pool carried unauthorized preassigned private truth and changed graph diagnostics.

Aggregate decisive outputs:

```json
{"actual_source_or_key_reads":0,"graph_assignable_changed":true,"preparation_identity_unchanged":true,"probe":"preassigned_private_truth_after_build","synthetic_only":true,"validator_accepted":true}
```

```json
{"accepted_with_original_external_preparation_identity":true,"actual_data_reads":0,"probe":"preassigned_truth_through_response_envelope","synthetic_only":true,"uncertain_response_preserved_none":true}
```

Smallest correction: enforce all retained source rows' reviewed_has_pii **is None** as a shared construction/validation invariant before any rebuild/response processing, including a pool formed through dataclass replacement. Add focused regressions through both validate_in_house_review_pool and validate_in_house_review_responses using unchanged trusted bindings/original external preparation identity. Keep public legacy helper/allocator unchanged, retain strong full graph/source/span rebuilding and preserve uncertain semantics. This is a material closed-preparation invariant; a passing synthetic suite does not override the reproduced defect.

## Correct reviewed boundaries

Versioned frozen protection/review bindings distinguish historical RAW artifact/receipt from historical union CONTENT digest, addon RAW artifact/receipt/content digest, combined-domain four-set digest and internal legacy protected-key digest. Inner legacy protected_union_sha256 remains historical content identity; inner protected_keys_sha256 binds actual combined keys. Constructor checks joined helper/parser/grouping/normalizer pins, fixed plan/design/allocator identities, exact role maps, strict schema/type/hex/revision fields and review-RAW equality. Digest maps copy into proxies. This is consistency/external-trust binding, not authentication of raw receipts/source bytes/labels.

Build validates actual four combined sets against both digest domains before public legacy whole-graph closure/pool selection. Legacy builder recomputes full graph against supplied source rows/keys, preserves malformed/excluded bridge rows and deterministic selection. New pool privately retains full graph, parsed rows, combined keys and validated native span inputs; nested containers are copied/frozen, private content repr=False, recursive immutability rejects mutable contents. Rebuilding the public legacy pool strengthens checks against self-rehashed core text/native span/member/selection manipulation when retained source provenance is fixed. _validate_core separately recomputes package/member/graph-membership commitments and verifies keys/text/span/UID/component/rubric/stream/count relationships. The above pre-review-truth omission is the remaining required correction.

The two new versioned identity domains include full serialized bindings plus legacy pool/member/membership/stream/count commitments. Validators require independently supplied trusted_bindings equality; response validator additionally requires separately expected preparation identity and exact closed schema before legacy decision validation. Same core packages with different valid addon proof change new scientific identity. Self-rehashed foreign bindings fail external equality. Source authenticity still belongs to future captured/attested IO: replacing all private source records with a different coherently parsed dataset is not ruled out by arbitrary nominal raw source hashes alone, and this pure module explicitly does not claim raw-source authentication.

Legacy package public fields remain opaque review_id, exact prompt, text/rubric digests and validated native span locations, without native categories/UIDs/group keys/partition roles/model scores. Response evidence is supplied explicitly; no response generation, native-to-binary label inference, model invocation, source I/O or allocator call exists in new module. Native-positive absent rejection, category/span evidence and uncertain None semantics remain legacy behavior. Historical modules/default bytes/protocol/rubric/quota/seeds/floors remain unchanged. Future twelve-input capture/RAW authority/actual combined protection/image/source/privacy publication gates are separate IO work, not an omission to patch into this pure assignment. This review does not authorize data preparation/review packages/allocation/fitting/scoring/final access; professor confirmation remains pending without blocking authorized provisional source work.

## Actual independent checks and commitments

Host `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_advpii_review.py -v` with exact worktree evaluation/shared PYTHONPATH and bytecode disabled: **13 PASS,0 SKIP,0 failures**. Separate legacy test_advpii_review.py command: **11 PASS,0 SKIP,0 failures**. Two independent invariant counterexamples reproduced as above. Both new sources strict UTF-8/AST PASS; `git diff --check b9f14c9 96b610f` PASS; two-new-file scope and clean exact tip verified before/after. No Docker/actual IO/source scan check claimed; root owns future integrated Linux validation. The source's recursive dataclass privacy and golden legacy digest were reviewed alongside the actual tests.

| Reviewed source | Actual RAW and LF SHA256 |
| --- | --- |
| evaluation/privoke_eval/in_house_advpii_review.py | 96f78dbac2407b6c5860f250eff5121097ad8a8d4114f32eeeddffc7adf2402e |
| evaluation/tests/test_in_house_advpii_review.py | df52c16edfc358e4f9c952e0502f98121bd9ec5123ca4490874dde512bcf19ff |

Required design read and independently hashed `in-house-addon-review-preparation-design-v1.md`: ddd7016cd01b8958a52173c9d92dc85fc34e09a1cf06119da51d33babbd8bf24. Handoff read/hash:5fdabdeb257eb8c5bd3ff29fab682e75e59d07034282584c13cb021522bd0af9. Read both complete new files, public legacy pool/span/response/allocator source, combined digest/ProtectedKeys/ParsedNativeRow types and shared/research/coding/documentation/evaluation context. Large reads were narrowed to decisive full function ranges before conclusions.

Review start2026-10-04 08:16:46 UTC; main validation checkpoint2026-10-04 08:18:56 UTC. Actual token telemetry unavailable; root owns overall elapsed/session accounting. Writes stopped after this receipt. Required next step: minimal invariant correction and focused independent re-review before integration/next IO implementation.
