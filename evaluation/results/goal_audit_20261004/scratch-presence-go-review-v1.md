# Independent Go scratch-presence contract review v1

Verdict: BLOCK on one bounded P2 producer/consumer mismatch; remaining reviewed contract and streaming scope clear.

Reviewed immutable revision: `b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5` in `D:/Git Worktrees/cascade-runtime-docs/Privoke-Research-Project`, base `61f12995dbcd3df0b72ebdd4361b62e451670472`. Branch remained clean at the reporting checkpoint. Configured Specialist gpt-6.1-sol/high, balanced ceiling; no descendants.

## Material finding

P2 — scratch response metadata can violate its own strict consumer contract. `services/model-streaming-service/cmd/server/streaming_server.go:48–55` applies `validateIdentifier(..., false)`, whose rule in `config.go:43–55` permits empty, Unicode and 129–256-byte consumer IDs. `responseMetadata` line 109 echoes this unchecked string. Actual shared `validate_scratch_presence_stream_metadata` (`shared/python/privoke_model/scratch_presence.py:205–207,233`) requires all metadata ASCII and consumer ID nonempty and at most 128 characters. Consequently a Go-successful scratch request can deliver a first chunk which the strict runtime rejects before allocation. The deployed default ASCII `client-runtime` consumer works; this is a bounded interoperability/error-contract defect, not an inference-safety bypass.

Smallest fix: apply nonempty ASCII, maximum 128 and existing no-control validation only when the requested explicit model ID is one of the six scratch IDs, before response construction (both unary and streaming go through GetModelParameters). Keep legacy request rules unchanged. Add request-level regressions for empty, Unicode, 128 and 129 ASCII consumers and an ordinary legacy consumer case. Do not weaken the Python/runtime first-chunk validator.

## Independent evidence and cleared scope

Read full five changed Go sources/tests and the relevant previous artifact/catalog/request tests, shared Python schema/loader, frozen design and addendum, and requested READMEs. Raw discrimination scans all root declarations before typed decode; duplicates and unknown/missing/null keys are rejected for declared scratch files, including discriminator replacement. File reads are bounded to 8 MiB plus one byte before JSON parsing, so growth beyond the cap rejects. Strict six-ID/profile/training-mode/version/provenance checks, tensor inventory/flags/shapes/value bounds and exact finite float32 round-trip checks agree with the shared contract. Scratch latest resolution and configured-latest reload are denied. Snapshot responses own float32 values, names/trainable CSV are sorted, configuration is compact and bounded, and complete metadata is attached only to chunk zero. Legacy sparse validation/math and protobuf schema were unchanged by this implementation.

Actual synthetic Python cross-language fixture was loaded by the stable shared loader: 13 tensors, 18,553 parameter values, fixture byte SHA256 `29c89983315b512f007d84829019ea847650021a88434e714795f52c9a942afd`. A Go-source-equivalent metadata construction has exactly 23 keys. Actual shared validation accepted normal `client-runtime`, rejected empty/Unicode/129-ASCII consumers. This probe tested the real shared validator, not Go execution; the acceptance side follows the exact inspected Go validation predicate.

Independent host command: `C:/Python313/python.exe -B -m unittest discover -s shared/python/tests -p test_scratch_presence.py -v`, with actual stable checkout on PYTHONPATH and bytecode disabled: 8 PASS, 0 skips, 0 failures (0.383 s). `go` and `gofmt` unavailable on host; no Go tests, Docker or services were run by this reviewer. Root separately reports actual Docker `go test -race ./...` exit 0; that is manager evidence and not recounted as an independent run. No actual dataset/model/final inputs were read.

## Canonical LF source commitments

| Path | SHA256 |
| --- | --- |
| `services/model-streaming-service/cmd/server/artifact.go` | `f952891a19ca55c24b79c33f32a5e55e534a1cf3ca1166a09edfb4fb9083056b` |
| `services/model-streaming-service/cmd/server/catalog.go` | `9da8270c4a7abaa6ee246451393c0246854e96c5dd24f54e0a134b21d0a0135a` |
| `services/model-streaming-service/cmd/server/streaming_server.go` | `940e7e83441f27ce67fa37b7f3c2bb96994c8b072cf2e59067b64220a8c76cee` |
| `services/model-streaming-service/cmd/server/scratch_presence.go` | `83e3af371d8ccfe47ebb4b6972eb63d6bc6447f6790836bdc8b41b2ec22262a7` |
| `services/model-streaming-service/cmd/server/scratch_presence_test.go` | `34ba38f645dad63de70e8910afdb7b4d6620f92c50350e718ed21e5c19a8ae40` |


Scope is source/contract acceptance only; no fitting, outcome, default promotion, human validation or IEEE claim. Runtime source remains frozen at 582821; queued legacy compatibility test repairs await the manager’s separate assignment. Token telemetry is unavailable; only root can report overall timing/usage.
