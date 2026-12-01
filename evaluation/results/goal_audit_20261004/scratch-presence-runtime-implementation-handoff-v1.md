# Scratch binary-presence runtime implementation handoff v1

Stable source tip `58282147430d48f0098f20ce16987fcb7b214825`, branch `codex/scratch-presence-runtime`, checkout `D:/Git Worktrees/text-representation-control/Privoke-Research-Project`, base `61f12995dbcd3df0b72ebdd4361b62e451670472`. Worktree clean; prior `codex/in-house-study-protocol` remains `9107410840fe038d4b2182cdde43e306bb4ea591`. Source writes stopped. Exactly ten owned paths changed. No shared/Go, sparse model, training, updater, protobuf, model artifact, dataset or serving configuration edits.

Source contract: architecture proposal raw SHA-256 `26f0cb8018c1fcc532f06e7a4d812194999f49cd74e66506f4e13d9779e64656`; addendum `f8da2b02416f1c19b7e94c3c889b521993f9683d718f4e064a092bde66a8aeae`; accepted independent review `d9e712a9420fad3dc2f77c0caa0b8b855ebee3fc6364f4741b6b4e52b65d61f9`.

## Changes and dependency interfaces

The new label-free module imports stdlib and NumPy only. `EncoderConfig` validates dimensions and encoder capacity before tensor allocation; `token_ids(text, config)` preserves legacy lowercase/hash tokenization without detector normalization. `NumpyTransformerEncoder(config, shaped_float32_arrays)` owns bytes-backed readonly arrays and a frozen config/map; `encode`, `encode_many`, `encode_tokens(ids, mask)` and `encoder_block` reject non-finite new-path states and invalid real-token/padding masks. `encode_tokens` distinguishes real first ID zero from excluded padding; subsequent real zero IDs reject. Legacy tokenization/CPU block delegate to the extracted exact equations. Legacy encode orchestration and both Torch methods remain exactly unchanged at AST level; legacy error/device behavior is retained.

`StreamedScratchPresenceModel` validates the shared scratch stream metadata/parameter contract, then copies/fixes snapshot dictionaries, tuples and arrays. It exposes one immutable identity and CPU binary probability; direct `predict_probability` normalizes raw text once, while gate `predict_normalized_probability` consumes canonical pipeline text without another normalization. Scalar affine arithmetic and clipped sigmoid use float32; stored threshold is .5, and decision thresholds retain effective float64 request values.

The scratch stream guard is anchored to requested scratch IDs and first/late architecture declarations. Complete first metadata is validated before any tensor access/accumulation; later metadata rejects before merging. Exact sorted tensor inventory/shapes, 1,024-value chunks, offsets, total chunk/value counts and cumulative 8 MiB transport bytes are checked before append. A legacy first chunk cannot later replace its architecture with scratch. Legacy stream metadata merging remains unchanged.

A separate scratch cache coalesces fetches, owns immutable wrappers, isolates H/F IDs and keys provenance refresh on artifact checksum as well as existing snapshot identity. Refreshed snapshots validate before cache reuse. `annotation_presence_model_for_streamer` dispatches inference; existing sparse training/cache methods remain separate. Hosting inference accepts six exact new IDs, while gradient validation remains sparse-only. The existing opt-in semantic gate permits those IDs and uses the canonical scratch method. Default behavior, contextual `privoke-balanced` prerequisite, semantic-only suppression, regex/NER results, remapping, visible errors and NOT_RUN optional-zero contract remain unchanged.

Shared dependency API read from the separate owner checkout; no dependency files copied/cherry-picked. The final focused check used stable owner HEAD `b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5` before/after its run, including hashes recorded in the log. This is dependency consumption, not independent shared/Go clearance. Root should integrate independently accepted shared/server changes before this runtime commit.

## Actual validation and limits

- Seven host tests passed, zero failures/errors/skips: four new encoder behavior tests and three existing pipeline failure-policy tests. They use synthetic tensors/text only; no actual model JSON or dataset opened. Encoder tests independently retain base NumPy equations/tokenization and compare exact float32 output bytes for all three actual profile dimension tuples, empty/Unicode/multicharacter/long-truncation text, and masked batches. Owned-array, capacity, invalid mask and finite-intermediate rejection checks passed.
- Ten new/affected source/test files compiled through Python `compile` without writing bytecode. AST comparison confirms three exact legacy methods: encode orchestration, `_predict_many_torch`, `_torch_encoder_block`. Staged diff whitespace check passed; final worktree is clean.
- Eighteen new synthetic scratch runtime/stream/cache/RPC/gate tests are **UNRUN** on this host, which lacks grpc/grpc_tools/spaCy and generated runtime bindings. The test module requires actual generated protobuf unconditionally; no dependency stubs or skipped tests counted as passes. Root's strict Docker run must exercise it and affected existing sparse/semantic/streamed/hosting suites after integration. Cross-framework tensor/logit/probability parity belongs to the separately assigned binary mechanics validation and is not claimed here.

Final host log: `scratch-presence-runtime-host-v2.log`, raw SHA-256 `ec1c09d758b1253c6ef9aebd90923a2656cb0b1101b8b93cbe32031736d5fd8b`. Earlier host-v1 log remains preserved; v2 covers the final finite-intermediate regression correction. No Docker, actual RPC/native/browser processes, network, catalog/service mutation, actual fitting/scoring, protected examples or model artifacts accessed. No performance, 90/90, default promotion, private-action safety or human/IEEE validation claim. Configured Specialist/high under balanced ceiling; actual token telemetry unavailable.

## Canonical LF source hashes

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
