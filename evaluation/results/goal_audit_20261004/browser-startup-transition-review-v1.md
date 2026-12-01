# Browser startup-transition independent review v1

Verdict: **NOT CLEAR** for declared frozen revision `6d2138ce3867c8be5756588ff4f32f4b1a531ff8`. The implementation preserves many existing guards but admits a premature predecessor exit and lacks a runner-enforced transition deadline. These must be repaired before a real installed-browser run. Independent critic `/root/study_evidence_review`, immediate manager `/root`, configured gpt-6.1-sol Specialist/high, balanced ceiling. No delegation or source edits.

## Scope and bindings

Source checkout supplied by root: `D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project`, branch `codex/browser-startup-transition`, base `29a2301e9fbd7d4e7d407f1a20d93d3f7e113198`. This sandbox's read-only Git diff returned not a Git repository, so revision/branch are root-supplied rather than independently verified here. Exact bytes below establish what was actually reviewed.

Read shared AGENTS.md/research/coding/Git and container/validation policies, docs index/evaluation/browser/runtime-supervisor/client-runtime/shared/model documentation, evaluation README, protocol, full resource sampler and its focused tests, transition/ACK/resource-window consumers and tests, and actual runner cold-session/settings/status/resource-finalization/cleanup paths. Required AGENTS.vision.md was absent in ROOT and assigned checkout; bounded filename discovery found no copy. This task performed no visual or computer-use operation. The missing policy file is disclosed rather than assumed read.

Accepted direction-only design receipt `D:/Git Repositories/Privoke-Research-Project/evaluation/results/goal_audit_20261004/installed-browser-startup-transition-design-review-v1.md` RAW SHA256 independently recomputed as `972bdbe4791a6dabaf1958b435a54feb05c322fa3ca390aa232ef55a161aeab4` and fully read. It does not itself approve this implementation.

| Reviewed file | Exact RAW SHA256 | Canonical LF SHA256 |
| --- | --- | --- |
| evaluation/run-installed-browser-capture.mjs | 55f237fa12d0f8023a38c8f4ea0d0028616b3de2b9aca52f3c3c335a9669b396 | 96c918729f0795d2caec58d34cd79ab6fbcbc6e5fdeeada2c968fecb00a878e4 |
| extension/test/installed-browser-resources.py | d6f24bad9e92a62100dd5ef7795002471443b1bf70b6686498364d3b1aecb14d | 1dd740b45c47f4748cccc2fa2119980b904a079bed3800697fd9e633ea134837 |
| extension/test/installed-browser-resources.test.py | 52dc84c03d74cfad571e4c29b9bd42afaec219454e1e882228f4dd16cc131cbe | e2cf257eacd4e4520bc9f59c74f07d2a873b38fe1f0614e57230c7e627a3176b |
| extension/test/installed-browser-evidence.mjs | cc4d4d2d585397328ed715f1a40661afa5c8419ca53bcb65801898e7a8b5062c | 8ed256e9c3cc1f5d5d50de84339afb671390796cda39c5eef12370f60be9ec9d |
| extension/test/installed-browser-evidence.test.mjs | c69c9d2fa0566d426387e05c11ca477c6907c87e723a9d08501720d3d4ca5128 | cd257a53c8ac9866eaf285635f14a72e978a5f18f6d5880c7a0f6a2aa9e7ef5e |
| paper/research/installed-browser-protocol.md | 849f3e8012b7a623b94870063667a999525ece5f26408583259e55640bb95021 | 77b0cdc14ce20648e7791fbda65da7edd485b092800a79b770fe0e4585858946 |

Canonical LF replaces CRLF only. Actual image/source/generated-code pins remain root-owned.

## Material findings

### R1: absence before DISPATCH can be accepted as authorized retirement

High confidence, actual consumer counterexample. In `installed-browser-resources.py:479-510`, observe checks a present predecessor row but handles an absent predecessor only for phase dispatched. With phase prepared and only the unchanged supervisor row, absence is silently accepted. At lines374-378, DISPATCH validates type/operation/phase but does not revalidate the predecessor's live identity before switching to dispatched. Thus an exit after PREPARE ACK and before DISPATCH can later be labeled predecessor_retired under the dispatched authorization. This is the exact premature-retirement failure the accepted direction required to reject.

Probe executed actual StartupTransition._accept and observe, with synthetic exact observed predecessor/supervisor rows, the actual fixed source/protocol/session/expiry fields and restored in-process live-/proc seams. Sequence: PREPARE accepted; observe only supervisor before dispatch; DISPATCH accepted; observe absent old; observe one correctly parented successor; COMMIT accepted with exact observed successor. Result: `PREMATURE_EXIT_COUNTEREXAMPLE: absent predecessor before DISPATCH accepted through COMMIT`. Recorded event sequence is `prepare,dispatch,predecessor_retired,commit`, so the final window's expected type sequence alone cannot distinguish this invalid lifecycle. No process was read/signaled or real browser used.

Impact: an unintended old-child exit can be turned into a completed intended transition even when the sampler has already observed its premature absence. Whether the later replacement follows a settings call does not authorize the earlier exit.

Smallest repair: prepared-phase absence or terminal/unreadable/reused predecessor must fail; revalidate the complete live predecessor and stable supervisor immediately before acknowledging DISPATCH. Test both absence between observations and exit between the last prepared observation and DISPATCH acceptance. The same strict fields/command/parent/startticks must be checked, not merely PID existence. Preserve the allowed post-DISPATCH, exact single-old retirement path.

### R2: sampler expiry does not bound a hung runner settings/status call

High confidence, actual consumer/source counterexample. `installed-browser-evidence.mjs:669-766` creates one expiry at697 but awaits getSettings/waitReady/captureRuntime/waitSampled/updateSettings/reap/COMMIT without an enforced absolute Promise deadline or sampler-failure race. Its concrete settings/status caller `run-installed-browser-capture.mjs:1570-1577` waits for an extension sendMessage callback inside page.evaluate without a callback timer. waitRuntimeReady:1526-1537 checks its own90s deadline only between awaited runtimeStatus calls. A stalled callback therefore prevents deadline checking and prevents transition cleanup despite the independent sampler having expired or exited.

Probe invoked actual runBoundedStartupTransition with synthetic valid initial identities and PREPARE/DISPATCH responses, then updateSettings advanced the supplied monotonic clock past the record's90s expiry and returned a never-settling Promise. An external25ms observation reported `RUNNER_DEADLINE_COUNTEREXAMPLE: actual transition remains pending after synthetic monotonic expiry in settings callback`. This is a virtual-clock branch probe, not a claim that90 seconds of wall time were measured.

Impact: the intended bounded transition can hang indefinitely in a callback and never reach the existing sampler close/reap/unknown-quiescence gate. A5s ACK timeout alone bounds only exchange operations.

Smallest repair: carry one nonrenewable absolute deadline through every post-preparation transition await, race actual settings/status calls against it and sampler termination, and prohibit late callbacks from continuing phase advancement after timeout. A timeout must stay failed and resolve in-flight operation/unknown lifecycle state before any monitored cleanup. Add actual caller/consumer tests for never-returning settings and status callbacks, expired dispatch/commit, and a late callback after timeout; no fixture/matrix or cleanup should execute prematurely. Initial status/setup timing remains measured explicitly and must follow the root's accepted whole-envelope interpretation.

## Diagnostics limitation

The accepted design additionally required closed typed process-failure evidence (role/reason, requested/observed identity/state/parent/command hashes and transition state/time), to distinguish identity failures before accepting retirement. Success retirement events are typed, but `_termination_disposition` still raises a generic message and `_terminal_diagnostic_payload:562-580` retains only exception class and frame locators. This is a remaining explicit design requirement; the review does not claim those failure diagnostics were implemented. Preserve the privacy restrictions while adding the bounded typed failure fields.

## Checks and preserved behavior

Independent host commands:

- `C:/Python313/python.exe -B extension/test/installed-browser-resources.test.py`: **30 PASS, 0 SKIP**,0.019s. Tests emulate process reads; psutil is stubbed if absent. No Linux process-sampling success implied.
- `node --test extension/test/installed-browser-evidence.test.mjs`: **35 PASS, 1 SKIP**,119.283ms. Generated protobuf codec check skipped because checkout npm dependencies are absent. Mandatory actual-image/generated-code/Linux checks remain root-owned and must run with no required skips after repair.

The actual tests cover acknowledged ordering, bounded ACK fields/digests, source/protocol match, strict exact-predecessor retirement during process-walk races, unrelated core-role failure, PID reuse/live-state rejection, multiple successor/foreign identity controls, final detector's own multi-observation CPU interval, distinct safe timestamps/500ms cadence, immutable CPU-window accounting and singleton null CPU, duplicate physical rows, and close/reap/hash/terminal validation before matrix. Unknown sampler quiescence blocks actual runner cleanup; late reaping preserves failure. Source cold-session order obtains COMMIT ACK and sampled final identity before the first fixture. Finalization is immediately after the30th measured request and before the first-session14-case matrix.

Fixed counts remain guarded:12 cold sessions,5 warmups/session,30 measured/session,14 matrix requests,446 page requests. Original/final detector records are separate; memory peaks are sampled maxima and not summed. No production runtime/supervisor source is changed by these six paths. These positives do not eliminate R1/R2 or supply actual installed-path performance.

No Docker, live browser, network, real dataset/fixture/model/catalogue/final access, process signal or source/Git mutation performed. Only this NEW ignored receipt is written. Review started2026-10-04 10:31:42 UTC. Token telemetry unavailable; root owns overall timing/usage reporting. Writes stop after receipt. A repair needs a new freeze and independent focused recheck before operation.
