# Scratch-presence runtime correction handoff v2

Frozen correction commit: `bc2912c7682ecd7db0ad7f13ee48ffac31327887`, branch `codex/scratch-presence-runtime`, checkout `D:/Git Worktrees/text-representation-control/Privoke-Research-Project`. Parent `58282147430d48f0098f20ce16987fcb7b214825`; original base `61f12995dbcd3df0b72ebdd4361b62e451670472`. Worktree clean; writes stopped. Configured gpt-6.1-sol Specialist/high, balanced ceiling.

## Narrow changes

Only streamed_model.py and test_semantic_presence_gate.py changed. Sparse default dispatch again invokes `presence_model_for_streamer(streamer)` positionally. Explicit refresh invokes `presence_model_for_streamer(streamer, force_refresh=True)`. Existing timed RPC mock/test_presence_runtime.py is unchanged byte-for-byte after LF normalization. The obsolete “three supported” assertion now checks the accurate “supported presence model” error. Added one focused actual-cache dispatch regression, including a positional-only delegate in the default case and an exact keyword assertion for explicit refresh. This is not mock widening of the original timer test. Scratch dispatch, APIs, schemas, weights and policy were unchanged.

## Checks

Actual host rerun: 7 PASS, 0 failures, 0 skips (4 encoder tests and 3 existing pipeline safety tests). All10 implementation/test files AST-parse; legacy encode and both Torch encoder methods remain AST-identical with base. git diff --check and staged diff --check passed. Shared dependency pinned at b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5 through host check; actual package imported first and its source path asserted before tests. No copies/stubs/dependency install used.

Passing log: `evaluation/results/goal_audit_20261004/scratch-presence-runtime-host-v4.log`, raw SHA256 `1a2152439365fb97ba3a2d558b026e043f6d1e3fd21e8470e30d2c8d71444d23`. Failed first attempt preserved separately as host-v3.log, SHA256 `cb1878ea51d305856b69de2c4e6ad6dc0b3e348d3d17c98b6555b4b159cf3800`: test path insertion selected the old local shared package; 4 encoder tests passed, pipeline module import failed. That setup failure was fixed in the runner import order without modifying source/dependencies. Earlier v1/v2 handoff logs remain unchanged.

The new dispatch test and mandatory18 scratch generated-wire tests are UNRUN on host because grpc/generated bindings/spaCy are unavailable, not counted as skips or passes. Root previously ran131 actual Docker tests with129 PASS/2 legacy failures; expected affected full suite now132 with the added regression, pending root actual rerun and independent correction review. No Docker, services, real model/dataset/final access occurred.

## Canonical LF commitments

| Path | SHA256 |
| --- | --- |
| `extension/client-runtime/src/transformer_encoder.py` | `e1c2eff98b367a2ee861fd5317bf3deed40b7c63867ff4102096747bf25e8766` |
| `extension/client-runtime/src/model.py` | `7ac64afadbfa3128b0f0385e0a29018142c468b7c4634a3d1505b6332f824f2b` |
| `extension/client-runtime/src/LLM/privoke/scratch_presence_model.py` | `206384b795cf94dec3cd3962dd46251259f30c176d4461f8af8ab69e87f91f56` |
| `extension/client-runtime/src/LLM/privoke/parameter_stream.py` | `4970b1585da3b389685bb52d94556d649cc4ce4299ae4477e53e944feed0b8b0` |
| `extension/client-runtime/src/LLM/privoke/streamed_model.py` | `9d8df0080186e21b8ce6af31dcce11fcf59bb253f449192ff79e83dc37081a82` |
| `extension/client-runtime/src/hosting/grpc_server.py` | `78d0bcd10879e76532a5af8a167be270dd9b6e3b7d87b3d984ddac67ca46afeb` |
| `extension/client-runtime/src/pipeline.py` | `a330bfb51d02480ca1122b645f0f720881404ab02f4a4b748c8a164eafd6f100` |
| `extension/client-runtime/test/test_transformer_encoder.py` | `55f99a14ffc253669100ce051bcd081708d090ad06e44e10a46715d9369bf5c4` |
| `extension/client-runtime/test/test_scratch_presence_runtime.py` | `d8576774b1d193e2165350e45073aced1b95d4d12f3be5a65410de13173a8eb6` |
| `extension/client-runtime/test/test_semantic_presence_gate.py` | `6ac49ab995a295c1b22680180f3ccdbcc74a97f1166108ebcdb51d0fb7cc2a2a` |


No fitting/performance/default promotion claim. Integration owner remains root; actual token telemetry unavailable.
