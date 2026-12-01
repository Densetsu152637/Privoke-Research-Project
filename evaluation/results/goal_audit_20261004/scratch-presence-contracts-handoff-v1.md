# Scratch-presence shared/server implementation handoff v1

Objective: additive offline scratch binary-presence schema, artifact validation and Go serving only. No runtime dispatch, binary trainer, fitting, data access, deployment or score claim. Worker configured gpt-6.1-sol Specialist/medium under balanced ceiling; actual token telemetry unavailable.

Worktree D:/Git Worktrees/cascade-runtime-docs/Privoke-Research-Project; branch codex/scratch-presence-contracts; base61f12995dbcd3df0b72ebdd4361b62e451670472. Old codex/in-house-transformer-training reference preserved. Shared-only dependency3c30a4f8f85cf8bd317151d29592e9661644a928; completed source checkpoint124411f4c91eb054e27145d91333108ec6fe4284 (clean, writes stopped). The latter includes the mandatory preparse raw resource correction to the initial checkpoint. Root has not integrated/accepted this implementation yet.

## Interfaces and decisions

stdlib-only scratch_presence.py exports SCRATCH_PRESENCE_ARCHITECTURE, SCRATCH_PRESENCE_MODEL_IDS (six exact immutable IDs), SCRATCH_PROFILES (dimensions), validate_scratch_presence_config(mapping,model_id=None)->copied dict; scratch_presence_tensor_shapes(config)->dict of tuple shapes; scratch_presence_trainable_names(config)->sorted tuple; validate_scratch_presence_parameters(config,parameters,shapes,trainable)->None; validate_scratch_presence_metadata(metadata,version)->None; validate_scratch_presence_stream_metadata(model_id,version,metadata)->copied config. Errors use ModelArtifactError. No inference/NumPy dependency in sharedschema.

Closed schemas bind exact dimensions/mode/ID, explicit offline flags, positive int64 timestamp, schema integer1, versions epoch1..10, exact finite float32 values, ASCII provenance and0.5 stored threshold. Wrong-architecture scratch IDs and wrong-ID scratch architecture reject. Common updater rejects scratch regardless of trainability. Raw Python read is bounded at8MiB+1 and rejects before decoding/parsing; duplicates including discriminator changes and invalid Unicode reject for scratch. Existing checksum/fingerprint math is unchanged.

Go raw root declarations are inspected before typed tensor decoding; scratch duplicate/closed-field/Unicode/flag validation follows before construction. Reads are bounded even if file size grows. Exact shapes/modes/provenance/counts apply; catalog forbids scratch latest at construction, load and revalidation. Go stream derives task/profile/mode/text_normalization/tokenizer/pooling/arithmetic, preserving metadata on chunk0 only. Scratch model_config is compacted before streaming to keep artifact whitespace from inflating the8KiB first-chunk configuration bound. Legacy metadata remains unchanged. No protobuf, numeric-value or updater-gradient caps changed. Shared synthetic efficient fixture includes negative zero, float32-rounded0.1, subnormal and large finite values, all newly generated public tensors; no released model read.

## Checks

- Host focused command: `$env:PYTHONPATH='<worktree>/shared/python'; C:/Python313/python.exe -B -m unittest discover -s shared/python/tests -p test_scratch_presence.py -v`:8 tests PASS,0skip. Covers six profiles/modes, shape/closed/flag/version/provenance/Unicode failures, huge-int and exact finite float32 checks, stream metadata/discriminator/consumer-control/CSV, raw duplicates/checksum/whitespace byte bound, preparse parser-not-called oversized source, offline denial and equal tensors with changed provenance checksum.
- Wider shared discover:34 tests executed;30PASS,4ERROR solely host ModuleNotFoundError grpc in unchanged stack_connection tests. Not a complete passing shared suite; root must use actual container dependencies. No installation attempted.
- AST parse of all three changed/new Python source/test files PASS. git diff --check and cached check PASS at both commits; final worktree clean.
- Go and gofmt unavailable on host. Five new Go test functions (subcases included) plus affected existing tests UNRUN. Root offered readonly mounted container formatting/checks after source freeze; neither formatting nor compilation/race is claimed. Go golden fixture load tests lexical checksum; actual float32 transport signed zero/subnormal and first-only derived metadata tested in source, catalog construction/reload and all six exact manifests/raw rejection included. Strict Docker Go race and complete shared/runtime integration checks remain root-owned prerequisites.

## Canonical LF SHA256 source commitments at124411f

- `shared/python/privoke_model/scratch_presence.py`: `9400c31538d20e609588791fa4a09ff9cb15378f32703e6892a2baec947a9a5e`
- `shared/python/privoke_model/artifact.py`: `e13543ac2581569f946ab055f24b899d01d09cbf9c381dcfa5369181ab6e36f9`
- `shared/python/tests/test_scratch_presence.py`: `8c5b0692cfbbeb23d15640158c74060143ac99ab5723fe45a87acad225db46b6`
- `shared/python/tests/fixtures/scratch-presence-efficient.json`: `16533640bae41b428c1af93aa335d9a7996937bb14b71cc2ac7ad835c61063ad`
- `services/model-streaming-service/cmd/server/artifact.go`: `62d23ae68667e18658b8780dadcd6c70a551015abe23f80accd9b15a4828db92`
- `services/model-streaming-service/cmd/server/scratch_presence.go`: `ad834c6d28d5a6093a743282d6a01b402c9853882e38f44ee0b6956675a84055`
- `services/model-streaming-service/cmd/server/catalog.go`: `72dff9eae80386390e2561138eb78025dc2879d456b4f7b297f9b3c4ee22996a`
- `services/model-streaming-service/cmd/server/streaming_server.go`: `b8d1588ccbe396da3a0256443db0874f786b475434f0dc81d144903633d2b0b1`
- `services/model-streaming-service/cmd/server/scratch_presence_test.go`: `1053cab6154592820722ebe3b7f5d3953f46a2e64520bf6b1ffac77f5f87be0f`

Next need: root-operated gofmt output/compile/race, independent stable source review, runtime consumer integration against the exact API and new source checkpoint. No catalog/model/service writes, actual data/final examples, network/Docker, PR/push or accepted-study mutations performed. Decisions/interface and failed host dependency checks are preserved here; source writes remain stopped.
