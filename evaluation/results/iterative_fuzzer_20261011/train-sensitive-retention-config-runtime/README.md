# Configuration repair runtime package

Status: ready for root review. Numerical release remains false.

Image `privoke-sr01-config-20261012-runtime:latest` is `sha256:d2401b4a720a431ddcf30ea39914ac073c16c313315fb011f22b8569f8576bcb`. It derives from accepted base `sha256:f9134c3abed3d2d94746937a4959fe971c70d2bb50622fa63cc7b8f3594bb74b` with only the two accepted Python source copies. The build used `--network none --pull=false`; no dependency installation occurred.

The full inherited image configuration compares equal. UID/GID remains 10001:10001, WorkingDir remains /workspace, CMD remains [python, src/grpc_main.py], and Entrypoint remains null. Root corrected the initial upstream-Dockerfile workdir assumption: frozen pilot04 runtime services explicitly use /workspace/extension/client-runtime and a python -c server entrypoint. That contract was inspected without starting services.

One `--rm --network none` container under the inherited UID imported the actual production training and retention modules, verified both absolute source paths/hashes, accepted sealed compact and pretty metadata, and rejected 11 changed/type/malformed/duplicate/nonfinite/nonobject/missing-key cases. Model calls and network events were empty, Python threads were unchanged, and all model caches remained empty. No training or inference function was called. The container and its default anonymous volume are removed by `--rm`.

This establishes focused actual-image import/configuration compatibility. It supplies no numerical quality evidence, training readiness, layer-execution evidence, or approval to create a clock or run a fit. No historical pilot, existing source file, or running service was changed. The earlier accepted AST/stub checks were not repeated.

See result.json, evidence/commands.json, evidence/build-01.json, evidence/defaults-after.json and evidence/probe-01.json. The artifact manifest hashes the package. One evidence-recording typo (PowerShell false instead of $false) was corrected without repeating the build/probe; evidence/metadata-record-recovery.json preserves it.

Root owns acceptance and eventual cleanup of the retained image. Package writes and runtime actions cease after manifest creation.
