# Browser startup-transition independent corrective review v2

Verdict: NOT CLEAR for the integration gate at frozen revision 4c4277835f2c6aa59ef1390130b2a2adbfe7b266. The two prior startup lifecycle/deadline findings are resolved in the actual consumers and synthetic probes. One explicit typed diagnostic acceptance gap remains: an unrelated role/PID failure is falsely bound to the transition supervisor's requested identity. This is a diagnostic truth defect; the process failure itself still rejects, and this review does not claim a new lifecycle false pass.

Critic /root/study_evidence_review, immediate manager /root, configured gpt-6.1-sol Specialist/high, balanced ceiling; no descendants. Read-only checkout D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project, branch codex/browser-startup-transition. Exact HEAD 4c4277835f2c6aa59ef1390130b2a2adbfe7b266 and empty status independently verified before and after checks. Git's sandbox-user ownership warning was handled with a command-scoped safe.directory option, without repository/global configuration changes. Prior immutable review-v1 was fully read and its RAW SHA256 independently verified: 1aa6f86e07d697cc3621a602b71721d528824e53716f989a794e7974ced776f0.

## Context and exact reviewed source

Read ROOT AGENTS.md, AGENTS.research.md, coding standards, Git usage, documentation index, Browser-extension README and relevant evaluation README sections. Retained prior full source review and read the complete six-file correction diff, affected actual sampler/runner/consumer functions, tests, and protocol. Initial combined documentation output was narrowed where truncated. AGENTS.vision.md is absent in ROOT and checkout as previously verified; no visual operation occurred. The accepted direction-only design and its previously verified digest remain the specification, not implementation approval.

| Frozen relative file | Lines | Bytes | Exact RAW SHA256 | LF-normalized SHA256 |
| --- | ---: | ---: | --- | --- |
| evaluation/run-installed-browser-capture.mjs | 2167 | 97961 | 0ad9715d4c6b8040044f5a87cc3dbd51c78552498c72190d6b700d1c5686b95e | 55107dbd5598723c2590363e7e78bc92f94fa21e667eb5b715795175a482f714 |
| extension/test/installed-browser-resources.py | 849 | 45108 | 94804ef75f96b372d42c2448ffc0f55bc6ed116a5a798d4f7d94511a02e32ef5 | 5796c632abd871da688c74614ba81c12c0aec6673f45a2a0f34c45597ddd55f7 |
| extension/test/installed-browser-resources.test.py | 660 | 37059 | 6551ab5052618b459196a606775afa8a86934247a1dcb332ab2332375095de12 | 6e5904be37b00427891e9739b7653718ee574e42b97f94807824a387bf4aff0d |
| extension/test/installed-browser-evidence.mjs | 1083 | 56969 | 7b5b44b85838f4d585faabd3a5990000f699988fb86018b8fb973bc48f378769 | 81ddf6dbbaca396e8989873ed8a0c0e4fb44a23256ac8b98163b6d071c5040f6 |
| extension/test/installed-browser-evidence.test.mjs | 996 | 61666 | f467023b872f84096aab1a663a95ff4e557cfd225e4dd13c38d115b94f5a337b | 081b4c170dcef2fa116c7552957e29a345dad131f5572c77230d02f53783b1ef |
| paper/research/installed-browser-protocol.md | 55 | 19173 | 3a5d02f9b5237bc7ce2f940dd8a6eddfc771cffe155bb3d367e16166d1dbe18d | c1c388f94e022cce637443674116f65cd2764b1dee8afc039e0a6b0c77923eda |

LF normalization replaces CRLF only. Actual consumed bytes and canonical source bytes are distinguished. No source/Git writes or production runtime changes performed.

## Resolved prior R1: predecessor must remain alive through dispatch acceptance

CLEAR for this finding. StartupTransition.observe now rejects prepared-phase predecessor absence rather than letting later DISPATCH classify it as authorized retirement. _accept(DISPATCH) re-reads the exact old PID/start ticks/state, rejects absence, terminal state, reuse and unreadable identity, then executes full _validate_live_predecessor before phase advancement or ACK. Full revalidation checks the prior sampled predecessor/supervisor and fresh command hash, parent PID/start ticks and supervisor identity. Existing source/control/expiry/one-shot/4-KiB guards remain; no unrelated role receives retirement leniency.

An independent actual consumer Python probe imported the real resource module through its test loader. Synthetic /proc stat, cmdline/status readers and stdout were patched and restored. It rejected seven cases: prepared observation without predecessor; old absence immediately before DISPATCH; same-tick terminal old; reused start ticks; changed detector command; changed parent PID; changed supervisor command. Each dispatch failure left phase prepared and produced no dispatch acceptance. A complete matched predecessor/supervisor control passed actual DISPATCH. No process was read or signaled.

## Resolved prior R2: one nonrenewable deadline bounds every transition await

CLEAR for this finding. runBoundedStartupTransition now fixes started+90 seconds before the initial settings read. Every settings/status/capture/sample/reap/ACK await races the remaining absolute deadline and samplerClosed, and checks the same deadline after resolution. Concrete extension callback waits receive the remaining budget and have a callback timer; readiness retries remain inside that remaining budget and the outer absolute race. The runner invokes settings only after both ACKs. A late completed operation cannot resume a rejected outer transition.

After settings dispatch and before verified COMMIT, failures are decorated startupLifecycleUnknown/preventMonitoredTeardown. The actual runner latches this flag, the resource finalizer closes/reaps the sampler then calls assertStartupLifecycleKnown, and finalizeResourceWindowBeforeCleanup prevents monitored session cleanup when that flag rejects. Provider/certificate teardown also checks this lifecycle flag. Existing unknown sampler quiescence gates remain.

An independent Node actual-consumer probe exercised all twelve awaited phases with controlled synthetic monotonic time/timers: initial settings, initial status, predecessor identity, predecessor sampling, PREPARE ACK, DISPATCH ACK, settings update, replacement status, replacement identity, predecessor reaping, replacement sampling and COMMIT ACK. Each was held pending, the same absolute deadline was fired, and each rejected with StartupTransitionDeadlineExceeded. Resolving its operation late caused zero later operations. Unknown lifecycle was true for every settings-or-later timeout and false before settings. Actual finalizeResourceWindowBeforeCleanup plus assertStartupLifecycleKnown produced cleanupSkipped with zero cleanup calls. Virtual time proves branch/deadline behavior; it is not a measured 90-second wall-clock trial.

The shipped actual-consumer tests also verify sampler termination during pending settings, no replacement-status call after a late settings result, bounded actual extracted extension callbacks/readiness helpers, control ACK ordering, and cleanup suppression.

## Remaining finding D1: typed diagnostic binds unrelated role to supervisor identity

P2, high confidence, blocks the explicit diagnostic integration criterion. At extension/test/installed-browser-resources.py:280-284, _termination_disposition chooses the predecessor for role detector and the supervisor for every other role whenever a transition record exists. It never verifies the failing PID matches that bound identity. Thus an Xvfb, native-host, Chromium root, foreign supervisor or foreign detector failure can be attributed to the transition's unrelated requested identity. The new closed field schema and hash-only privacy restrictions do not prevent this semantically false join.

Actual independent public-consumer counterexample used a dispatched transition with supervisor PID 123, start ticks 200, command SHA256 0834c2d60725ac5902257b3b78dd161ad26d1c0290dbf1e47cc14add5b8c8142, and detector predecessor PID 321. This actual call was executed:

```python
_termination_disposition(
    'xvfb', False, 'PID exited before stat snapshot',
    transition=transition, pid=999, identity=None,
)
```

Synthetic /proc readers were patched, so no real process access occurred. The resulting ProcessIdentityFailure was passed through actual _terminal_diagnostic_payload and produced:

```json
{"role":"xvfb","requested_pid":123,"observed_pid":999,"requested_command_sha256":"0834c2d60725ac5902257b3b78dd161ad26d1c0290dbf1e47cc14add5b8c8142","supervisor_pid":123}
```

The role/PID is Xvfb 999 but the requested process identity is supervisor 123. This is not an unknown field or private message leak; it is fabricated provenance for an unrelated process role. The failure still rejects rather than granting retirement. The focused tests cover correct detector/supervisor typed diagnostics but do not expose this other-role mismatch.

Smallest repair: use a transition predecessor/supervisor requested identity only when BOTH the role and PID match that bound identity. For unrelated processes use their actual enumerated/previously captured role identity, or explicitly null if unavailable; never substitute the supervisor or predecessor. Add negatives for Xvfb/native host/profile-root Chromium and foreign detector/supervisor PID, while retaining exact matched predecessor/supervisor diagnostics, privacy, and unchanged strict failures. Root confirmed this gap and requested a frozen NOT CLEAR receipt before a new correction/re-review. No integration or execution approval is granted here.

## Checks, preserved scope and limits

Commands executed independently against the frozen checkout:

- C:/Python313/python.exe -B extension/test/installed-browser-resources.test.py: 35 PASS, zero skips/failures, 0.019s.
- node --test extension/test/installed-browser-evidence.test.mjs: 39 total, 38 PASS, one SKIP, zero failures, 388.2438ms. Generated protobuf codec check skipped because checkout extension npm dependencies are absent; this is not a pass.
- C:/Python313/python.exe -B - with in-process actual resource-consumer probe described above: seven identity rejection cases, valid dispatch, and confirmed D1 diagnostic counterexample.
- node --input-type=module - importing the actual evidence module: twelve absolute-deadline rejection cases, zero late phase advances, zero unknown-lifecycle cleanup calls.
- Read-only Git HEAD/branch/status checks before and after, and exact RAW/LF six-file inventory after probes.

Source and passing tests preserve 12 cold sessions, five warmups and thirty measured requests per session, the fourteen-case matrix and fixed 446 request count. Per-window counter intervals, the final detector's own distinct-time CPU interval, strict timestamps and <=500-ms cadence, duplicate physical identity rejection, and close/reap/hash/validation before matrix remain unchanged. The protocol is v4 and retains the distinction between ACK authorization and causal proof of an exit.

No Docker, network, live browser, datasets, real models/fixtures, protected keys, final data, catalogue, serving operation, process signal, PR/push/contact or cleanup occurred. Actual fresh-image/generated-code/Linux and installed-browser execution remain root-owned and unrun by this reviewer. Source review plus host synthetics does not establish installed-path performance. The integration gate requires D1 correction and focused independent re-review; subsequent root execution still needs its own source/image/resource trust receipts.

Review start 2026-10-04 11:10:02 UTC; pre-receipt checkpoint 2026-10-04 11:14:04 UTC (4m 02s). Actual token telemetry unavailable; no usage estimate invented. Root owns overall elapsed/usage reporting. This new ignored receipt is immutable and reviewer stops writes after freeze.
