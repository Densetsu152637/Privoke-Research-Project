# Scratch-presence export parity handoff

Implementation commit: `17e1a90576861bfae55a3cb3c8713469db68e1ae` on `codex/scratch-presence-export-parity`, based on integrated source `4c55e34fd81b401cf88a67ff7b090e3f20726d9b`. Worktree is clean.

The new standalone gate creates each Efficient/Balanced/Quality × head-only/full trainer pair, performs one synthetic Adam step per arm, canonical-JSON roundtrips and validates artifacts, passes generated protobuf chunks through the actual `ModelParameterStreamer` with only the channel transport substituted, and runs the actual immutable `StreamedScratchPresenceModel`. Checks include flat float32 bytes/shapes/fingerprint and full stream metadata identity, batched-vs-single trainer logits, clipped-sigmoid parity (`2e-6 + 2e-5*abs(reference)`), raw-vs-once-normalized input, Unicode/empty/ragged/truncated texts, stored-threshold classification, and threshold boundary comparisons. The boundary checks are math over returned probabilities; they do not claim arbitrary-threshold runtime-wrapper support.

Run from repository root after integrating the commit:

```powershell
docker compose -f evaluation/compose.training-parity.yml run --build --rm --no-deps in-house-presence-export-parity
```

The image is network-isolated at runtime, read-only, non-root, resource-capped, and has no volumes or model/data/catalog artifacts. It generates bindings from the checked-in `parameters.proto` during build. This was not built or run by the worker.

Checks: `python -m py_compile evaluation/tests/test_in_house_presence_export_parity.py` passed; `git diff --cached --check` passed. Host unittest was attempted but could not import `privoke.v1` because generated protobuf bindings are absent on the host; exact generated bindings and grpc dependencies are supplied by the dedicated image. Docker execution and numerical parity remain pending root validation.

LF-normalized file SHA-256:
- `evaluation/tests/test_in_house_presence_export_parity.py`: `9ee994cfc868aca34e210a3a4abab5445963cc4fcb80f96bb8738caf3bc1af04`
- `evaluation/Dockerfile.training-parity`: `eb3fb3933018b1e56eb888fec27d5970772b204b053e53b678c0111a02709a50`
- `evaluation/compose.training-parity.yml`: `eafa75cd32f29ebfd089de465d6b06d42d9357a2d21645712247ad0e466b17a9`
- `evaluation/requirements-training-parity.txt`: `dd5bd2854f2b62b44e46d2e861a91125b60317d6599bd242f1d8fad9d1e8beda`