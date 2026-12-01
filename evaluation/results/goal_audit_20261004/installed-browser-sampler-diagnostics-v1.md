# Installed-browser sampler diagnostics implementation

Date: 2026-10-04. Source branch `codex/browser-sampler-diagnostics`; base `61f12995dbcd3df0b72ebdd4361b62e451670472`; committed tip `b3237c9623d2212b9d8ab352514325276c0583a8`. Five assigned source/test paths only. No Docker/browser/runtime process, network, model, or dataset was accessed.

The runner now records the expected supervisor and detector role/PID/start-tick pairs in the private receipt before the five-second identity wait. On timeout, it records per-pair exact and finite-start-time sample counts and bounded distinct observed role/PID/tick pairs. After reaping, it records the sampler process close code/signal and validates a separate exclusive terminal JSON sidecar. Python emits only status, written-sample count, exception class, and at most 12 traceback frames containing basename/function/line; exception messages, locals, commands, and environment are omitted. Missing/invalid terminal evidence remains a failure. The original timeout, process identity checks, resource requirements, and 12-session gate are unchanged.

## Validation

- Node syntax: `node --check evaluation/run-installed-browser-capture.mjs`, `node --check extension/test/installed-browser-evidence.mjs`, and `node --check extension/test/installed-browser-evidence.test.mjs` — PASS.
- Python syntax: in-memory `compile()` for both assigned Python files using `C:\Python313\python.exe` — PASS.
- `node --test extension/test/installed-browser-evidence.test.mjs` — 20 total, 19 passed, 1 skipped because extension npm/generated protobuf dependencies are absent in this source checkout.
- `C:\Python313\python.exe extension/test/installed-browser-resources.test.py` — 14 tests passed.
- `git diff --check` and staged diff check — PASS; worktree clean at committed tip.

The generated-codec test remains unverified locally. No browser study, Docker build, service, or live runtime was run. This implementation improves failure evidence; it does not explain the V6 mismatch or establish a successful installed-browser run.

Canonical LF SHA-256 commitments at the committed tip:

- `evaluation/run-installed-browser-capture.mjs`: `230f96deb7339ad407cc6e851943c3b3b4ff2c75a1b8ea0e4e659839ce191b8c`
- `extension/test/installed-browser-evidence.mjs`: `8342737f37581fefb0c77d0b975a814830ccbb03a8c4e273323d5835ccfb2012`
- `extension/test/installed-browser-evidence.test.mjs`: `e22535dce8705a3ed754840e66b1e2d30b8c278fbfd67e18845f19630ef17190`
- `extension/test/installed-browser-resources.py`: `0f0d85e6887b2fd8c4f246d7db1b87598c6b01dbd1cd38e7f0b1e3fdfb8f042f`
- `extension/test/installed-browser-resources.test.py`: `0c2181c1514912b8bbfc11cb3ae3924a0a2d9df70c41fa8a7e4d6522b9af0c41`
