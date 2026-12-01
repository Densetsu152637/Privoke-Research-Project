# Scratch-presence export parity handoff v2

Correction commit: `6d27f068299ae07054bd0a929c4078125a32b467` on `codex/scratch-presence-export-parity`, atop `17e1a90576861bfae55a3cb3c8713469db68e1ae`. Worktree is clean. The earlier v1 receipt is preserved as historical evidence and superseded by this correction.

Build fixes: the Dockerfile copies both requirement files under their actual names before installing the parity requirements; the parity file includes exact grpcio/grpcio-tools/protobuf 1.82.1/1.82.1/7.35.1 and python-dotenv 1.1.1 pins (the base training file also contains its exact pins); `privoke_contracts` is copied because legacy `ModelConfig` imports it.

Transport fixes: fake channel now implements both generated-stub `unary_unary` registrations with callables that fail if invoked, and the streaming registration asserts the exact method path and exact serialized `ModelParametersRequest` bytes. The test imports the actual runtime source files under a private namespace and removes that namespace’s `sys.modules` entries on import completion, avoiding mutation of evaluator `src.LLM` package state. This checks the real streamer and immutable wrapper source with generated protobuf and in-memory transport; it does not test production package initialization, live gRPC, Go service, or full pipeline.

Checks: `python -m py_compile evaluation/tests/test_in_house_presence_export_parity.py` passed; `git diff --check` passed. Host unittest remains unrun successfully: this host lacks generated `privoke.v1` bindings (the test fails at import before execution). No Docker build or test was run; root owns that validation.

Root command:

```powershell
docker compose -f evaluation/compose.training-parity.yml run --build --rm --no-deps in-house-presence-export-parity
```

LF-normalized file SHA-256:
- `evaluation/tests/test_in_house_presence_export_parity.py`: `8de18c41769d746e8f175933c6bdbfb85232bdeda807508d56454812d68eecea`
- `evaluation/Dockerfile.training-parity`: `2197e57ed69a30ea900f1230ec7ee4980122521d8b2425b3bdcdbaea86130afb`
- `evaluation/compose.training-parity.yml`: `eafa75cd32f29ebfd089de465d6b06d42d9357a2d21645712247ad0e466b17a9`
- `evaluation/requirements-training-parity.txt`: `dbc6beb7e966cf4fbc2b47cc88d1941295cfc183bec4de7b9e9b22fe78d9e2a9`