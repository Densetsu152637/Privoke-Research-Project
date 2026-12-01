# Independent installed-browser correction review v3

Verdict: BLOCK on one remaining P2 failure-evidence preservation issue at stable `93d12fb5ec59e7755f81db29de47a9e7884a4e65`. All six material v2 findings are resolved in the focused corrections. This review does not establish installed-browser execution or build success. Earlier v1/v2 receipts remain unchanged.

Reviewer `/root/presence_critic`, immediate manager `/root`; configured gpt-6.1-sol Specialist/high, balanced ceiling. Worktree `D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project`, branch `codex/installed-browser-evidence`. Exact HEAD and clean status checked. Current corrected files normalized only from CRLF to LF equal the immutable Git blobs. No Docker, native host, browser, live RPC, model, dataset or final access; only this ignored receipt written. Child token telemetry unavailable.

## Corrected source bindings

| File | Canonical LF SHA-256 |
| --- | --- |
| `evaluation/Dockerfile.browser-installed` | `1b627a42b310af7e74b1f06dcaca798cdc4daabfaa169dcc706426b1d4a3e20e` |
| `evaluation/run-installed-browser-capture.mjs` | `448c33c9d8e77df2a7abe975e1118ace6960bfe834b55d385431f7899bb09250` |
| `extension/test/installed-browser-evidence.mjs` | `96270dcc91fa1f6e1bfe662327b683e3f5ffd3a2966b3403a657677d730df645` |
| `extension/test/installed-browser-evidence.test.mjs` | `5f9e66ecf1a0b617c83bb0b83b3b4134087a6976e099516c903ce10be9a4bac1` |
| `paper/research/installed-browser-protocol.md` | `381951d98bc1168cc838f02e17fafd1bf4218144cda07ff0a3d716ac6d179115` |

Review scope: entire focused `422fa482..93d12fb5` five-file correction diff, previously reviewed v2 receipt, exact changed controller consumers, and actual runtime skip serializer/supervisor lifecycle producers. Accepted unchanged framing, isolation, native registration, image-binding, workload, cleanup and source-integrity contracts were not needlessly re-audited.

## Sole remaining material finding

**P2 — computed partial resource evidence is discarded when its new completeness check fails.** Controller lines 222–225 call `assertCompleteResourceEvidence(receipt.resourceSampling)` and catch its failure by replacing `receipt.resourceSampling` with `{ error: ... }`. If `resourceSummary` already returned a validly computed partial summary, this removes all role records, available values/nulls and missing RSS/CPU/start-tick/cgroup counters from the top-level failure receipt. Raw sample files and their hashes survive, and the run correctly fails; this is not a false-success or process-ownership defect. It nevertheless violates the explicit requirement to preserve unavailable/partial aggregate evidence and makes the actual failure less reviewable.

Smallest correction: retain the existing computed `resourceSampling` object and attach a validation error to it. Use an error-only fallback only if summary construction itself failed before an object was available. A focused synthetic test should prove that a missing-field failure preserves its original counters, null PSS/available values and process records while still recording failure. No source changes were made by this reviewer.

## Six v2 corrections cleared

1. `runBypassCase` lines 655–701 now waits only for the known detector to exit, requires closed port 50057, retains known supervisor PID/start ticks/command and exclusive 8080/50056 ownership, and binds recovery to that same supervisor. This agrees with `RuntimeProcessSupervisor.set_enabled/stop`, which stops the detector while preserving the control plane. An independent synthetic extraction of the whole corrected function passed with one waited detector, retained supervisor ownership and the same supervisor passed into recovery.
2. The response validator now accepts only the producer's exact `Skipped after regex returned BLOCK.` NER skip, with aggregate error empty, regex status/error valid and a concrete regex BLOCK result. The original pipeline/grpc serializer were checked; a producer-shaped synthetic BLOCK now passes, and wrong reasons/regex actions fail in the focused tests. Arbitrary errors were not reclassified as successful skips.
3. Websocket hooks use Page events for existing and future pages. An independent synthetic EventEmitter probe captured attempts from both. Protocol and receipt explicitly disclose worker-websocket and pre-hook gaps, with network-none as independent egress control. This matches the [official Page websocket event](https://playwright.dev/docs/api/class-page#page-event-websocket) checked in v2; no unsupported BrowserContext websocket event remains.
4. The strict in-container generated-codec environment flag precedes the Docker RUN containing unit tests. Missing codec/dependencies therefore cannot use the host's permitted skip branch during that build step. Actual Docker execution remains unrun here.
5. Timing names now state browser launch to worker observation and status to listener verification. The protocol removes unsupported native/supervisor/bridge readiness intervals and preserves signed process-birth offsets as birth offsets. No measured startup/readiness result is asserted.
6. `assertCompleteResourceEvidence` rejects partial required RSS, CPU and start-tick counters and incomplete cgroup samples while preserving optional unavailable PSS. The former four-role missing-RSS/CPU path is rejected. The remaining finding concerns retaining that computed failure evidence, not weakening the completeness guard. Trailer status validation additionally restricts canonical gRPC statuses to 0–16.

## Actual validation and boundary

- Host `node evaluation/run-installed-browser-unit-tests.mjs`: nine tests, eight PASS, zero FAIL, one generated-codec npm-dependency SKIP. No installed proof follows from this suite.
- `node --check evaluation/run-installed-browser-capture.mjs`: PASS.
- Independent pure synthetic probes: corrected complete master-off function PASS; existing/future Page websocket hooks PASS; producer-shaped BLOCK PASS; partial resource rejection PASS. Zero live calls.
- Exact stable revision, clean working tree, five file hashes and fresh ignored receipt path checked.

All previous scope limits remain: actual generated-codec Docker check, loaded-extension/native-launch path, the 446 probes, process/resource timing and final cleanup are pending root-owned build/execution evidence. Provisional code clearance after the one small correction would not certify reliability, detector accuracy, real-provider behavior, deployment safety, workload generalization or protected-final results.
