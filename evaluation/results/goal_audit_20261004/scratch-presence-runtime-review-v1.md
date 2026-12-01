# Scratch-presence runtime independent review v1

Conclusion: **BLOCK integration pending two affected legacy-test corrections and a passing rerun**. The scoped runtime implementation has no additional material source contradiction identified against the accepted proposal/addendum. This is not permission for models/data/fitting/catalog operations.

Reviewed exact58282147430d48f0098f20ce16987fcb7b214825, branchcodex/scratch-presence-runtime, clean worktree D:/Git Worktrees/text-representation-control/Privoke-Research-Project, base61f12995dbcd3df0b72ebdd4361b62e451670472. Shared dependency read at separate frozenb1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5. All10 handoff LF hashes match. Full changed diff/new encoder/wrapper/test sources reviewed against design26f0cb8018c1fcc532f06e7a4d812194999f49cd74e66506f4e13d9779e64656 and addendumf8da2b02416f1c19b7e94c3c889b521993f9683d718f4e064a092bde66a8aeae. No source changes made.

## Focused findings

1. **P2: default sparse delegation changes a previously positional invocation shape**, streamed_model.py lines202–203. The new dispatcher forwards force_refresh=False explicitly. Existing test_presence_runtime.py lines365–375 intercepts presence_model_for_streamer with a positional-only lambda to assert request timing starts before fetch. Root's actual generated-wire run now returns an error instead of the expected inference result. The concrete original method already accepts keyword-only force_refresh, so this is not evidence of a production signature incompatibility. Nevertheless the smallest compatibility-preserving production correction is to delegate without the keyword for the default case, and pass force_refresh=True only on the explicit refresh case. This retains the existing timing test/interceptor unchanged rather than merely widening its mock. Required refresh behavior remains identical. Add/retain focused default and explicit-refresh dispatch coverage.

2. **P2: stale supported-ID message assertion**, test_semantic_presence_gate.py lines284–290. The old “three supported” string is no longer true with six additional IDs; implementation correctly rejects the unknown ID using “supported presence model.” Update this assertion to the new truthful error contract; do not restore a misleading three-ID error message or relax unknown-ID rejection.

No deeper defect was found in the inspected first/late metadata guard, exact tensor/chunk bounds, immutable ownership, inference-vs-training separation, threshold endpoints or NOT_RUN optionals. The two failures prevent calling the affected integrated runtime suite passed.

## Source/evidence assessment

- Encoder extraction retains token regex/hash/leading real0, no normalization inside legacy tokenization, layer prefix and NumPy arithmetic/order. Legacy encode orchestration and both Torch encoder methods compare AST-identically with base. Independently executed all four new encoder tests: exact float32-byte CPU parity on all three profile tuples, empty/Unicode/truncated inputs; real0/padded0 distinction; immutable backing arrays/config; bounded shapes and nonfinite-intermediate rejection.
- Scratch wrapper validates strict shared first metadata/config/provenance/trainability, then owns mapping-proxy snapshots and bytes-backed readonly float32 arrays. Raw prediction normalizes once; the gate calls the canonical-text method. Logit finiteness precedes clipping; clipping/sigmoid uses NumPy float32. Additional pure synthetic check confirmed the prescribed extreme head fixture produces a nonfinite logit on this host; no production wrapper or RPC was mocked/executed here.
- Stream guard is anchored to exact requested scratch identities/prefix and first architecture, rejecting legacy-first/late scratch discriminator swaps. Complete metadata validates before parameter access; each byte/name/sorted-shape/offset/count/finite-float32 check precedes append. Expected totals and timestamps are rechecked; later nonempty scratch metadata rejects before merge. Legacy stream merging remains unchanged.
- Scratch cache validates refreshed snapshots before considering reuse, isolates target+ID/H/F, and includes artifact checksum with existing config/tensor identity; provenance-only artifact replacement refreshes immutable wrapper. Sparse training entry point remains separate. Detect accepts six exact IDs; ComputePresenceGradients keeps its original sparse prefix validator. Contextual ModelConfig and sparse wrapper reject scratch architecture.
- Existing semantic/context model binding, semantic-only suppression, regex/NER remapping/findings and visible failure behavior remain unchanged. NOT_RUN echoes requested ID/explicit0 threshold but no fetched presence identity/probability; optional protobuf number serialization is unchanged. New18 tests inspect actual generated types unconditionally. They contain no dependency-skipped or fake-binding acceptance path.

## Actual checks and limits

Reviewer host:4 new encoder tests plus3 existing pipeline failure-policy tests PASS,0skip. Changed10 files AST-parse PASS; all10 source commitments match; three legacy method AST equality checks PASS; git diff61f12995..582821 --check PASS. No full generated-wire execution performed by this reviewer: host lacks grpc/generated bindings. Root separately reported actual Docker131tests:129PASS/2FAIL, all18 new scratch tests PASS. That is manager-provided execution evidence, not a reviewer host rerun. Root failure log raw SHA256: e6293932c6e45afa3259c2db1d06d7e9995aef4abf401728246a426fa3bab718. Its bytes are preserved unchanged; no raw prompts/payloads were reproduced.

After the two narrow fixes, independently check the stable correction diff and rerun affected legacy/new scratch suites in root's actual generated-wire container before integration acceptance. Cross-framework binary trainer tolerance/export/gradient/rollback checks and real study/data/machine-contract gates remain separate and unrun. No source/Git/Docker/network/model/data/final operations occurred. Actual token telemetry unavailable. Writes stopped.

## Canonical LF source commitments

- `extension/client-runtime/src/transformer_encoder.py`: `e1c2eff98b367a2ee861fd5317bf3deed40b7c63867ff4102096747bf25e8766`
- `extension/client-runtime/src/model.py`: `7ac64afadbfa3128b0f0385e0a29018142c468b7c4634a3d1505b6332f824f2b`
- `extension/client-runtime/src/LLM/privoke/scratch_presence_model.py`: `206384b795cf94dec3cd3962dd46251259f30c176d4461f8af8ab69e87f91f56`
- `extension/client-runtime/src/LLM/privoke/parameter_stream.py`: `4970b1585da3b389685bb52d94556d649cc4ce4299ae4477e53e944feed0b8b0`
- `extension/client-runtime/src/LLM/privoke/streamed_model.py`: `9313011f396982848f4f75c86508a0f4ea32271e7b04f8b08d0ddf686e18c921`
- `extension/client-runtime/src/hosting/grpc_server.py`: `78d0bcd10879e76532a5af8a167be270dd9b6e3b7d87b3d984ddac67ca46afeb`
- `extension/client-runtime/src/pipeline.py`: `a330bfb51d02480ca1122b645f0f720881404ab02f4a4b748c8a164eafd6f100`
- `extension/client-runtime/test/test_transformer_encoder.py`: `55f99a14ffc253669100ce051bcd081708d090ad06e44e10a46715d9369bf5c4`
- `extension/client-runtime/test/test_scratch_presence_runtime.py`: `d8576774b1d193e2165350e45073aced1b95d4d12f3be5a65410de13173a8eb6`
- `extension/client-runtime/test/test_semantic_presence_gate.py`: `3a3a3838c4db3353a31679e63a6355ac7954937f551fab71bf35219e51aeeec4`
