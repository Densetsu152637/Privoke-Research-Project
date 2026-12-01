# Independent browser resource correction review v2

Verdict: BLOCK on one remaining parent-provenance defect. The three v1 primary collector findings are resolved, but direct native-parent attestation can still receive a mismatched parent identity. Root assigned a narrow correction after the precise repro; this receipt binds immutable e7b9b6e and does not clear any later worktree change.

Reviewed `e7b9b6ed253adc325d3be3fb7ac3ddbc3bd93b45` versus `e9bef180b813842ddd07310dccc19baa6e397640`, D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project, branch codex/installed-browser-evidence, initially clean/stopped. Reviewer gpt-6.1-sol Specialist/high, balanced ceiling, immediate manager root, no descendants, token telemetry unavailable. Prior v1 receipt remains unchanged, SHA-256 `5306f8949e6772f48e179ae12ff9c62282b21c8f122d4aa66804e271810753f1`.

## Remaining material finding

**P2: parent PID and parent start ticks are not one consistent association.** In `extension/test/installed-browser-resources.py`, the child PPid is read before metric collection, but parent_start_ticks is read after the child after-stat check. No earlier parent snapshot or repeated child PPid check validates that relationship. Child lifetime stability alone cannot detect reparenting or replacement of the previously captured parent PID. Thus a native child can emit the old parent PID coupled to a later process's start ticks.

This is materially consumed by `assertNativeParentBinding` and nativeLaunchAttestation: they match sampled native (ppid,parent_start_ticks) against sampled Chromium (pid,start_ticks), and that match can label native launch directly observed. Merely qualifying sampled maxima or identity-race drops does not repair the association.

Precise immutable actual-consumer repro: execute e7b9b6e collector bytes in memory, with all psutil/proc calls mocked. Enumeration/fresh child creation identity and both child stat snapshots match. Its first fresh.ppid returns fake parent A; during memory_info the same child is reparented to B and A's PID is recycled. The eventual _start_ticks(A) returns the replacement's ticks. Actual _processes emits (A PID,replacement ticks) although the stable child is now under B. The actual immutable assertNativeParentBinding returns true against a synthetic sampled replacement-browser identity (A PID,replacement ticks). Aggregate repro output: stale parent binding emitted true; actual native binding accepts repro row true; actual proc access 0.

Smallest fix: bracket parent identity and repeat the child's PPid around parent lookup/metrics, as well as the existing child stat bracket. Verify the parent PID/start-tick association remained the same. If it changed or became unavailable, emit an explicitly unavailable/null binding or fail; never substitute a later parent's ticks. Add actual _processes consumer tests for stable parent, child reparenting and parent PID reuse, and show replacement browser identity cannot produce a direct attestation from an unavailable parent binding.

Exact immutable source locators: parent_pid = fresh.ppid() at line 183, memory = fresh.memory_info() at line 184, after = _process_stat_identity(pid) at line 187, "parent_start_ticks": at line 201.

## Resolved prior findings / unchanged gates

- Fresh creation identity is compared to enumeration identity. Fresh command, parent PID, RSS, CPU and optional PSS are collected between matching child start-tick snapshots; reuse/absence cannot emit cached metrics under a new child identity. Required non-Chromium roles and Chromium roots refuse the drop disposition. Confirmed old nonroot Chromium child disappearance/replacement is counted rather than returned as a valid row.
- Process stat verifies requested PID, name delimiters, accepted state framing, adequate field count and nonnegative ticks. Wrong-PID/negative-tick tests now exist.
- New tests call actual _processes for fresh metrics, child identity transition, permitted child disappearance, refused root disappearance/reuse and refused required-role reuse. They replace the former helper-only coverage. The aggregate still requires concrete role coverage, every emitted required RSS/CPU/start-tick sample and complete cgroup counters; PSS remains optional. These gates must not be weakened for the parent fix.
- JS consumer/aggregate and Docker/unit integration are unchanged from e9bef. The evaluation-owned test wrapper runs Python after successful Node tests and propagates errors/nonzero status; the image copies that Python test. No production change, fixture/action/count/model/policy/protocol change occurs. Historical V5 remains failed with 10 missing identities, not retrospectively reconstructed as proven exit races.

## Executed checks

Evaluation-owned `run-installed-browser-unit-tests.mjs` was executed from its immutable bytes in memory, with only portability substitutions: import.meta.url fixed to its original worktree file URL and the fixed Linux Python executable mapped to C:/Python313/python.exe. PYTHONDONTWRITEBYTECODE=1 prevented checkout bytecode writes. No source file was edited. Results before root's correction redirection: Python 10 PASS, 0 skips; Node 18 total, 17 PASS, 0 failures, 1 generated-codec dependency SKIP. This host mapping is not the exact Linux/Docker invocation; mandatory no-skip container validation remains root-owned.

Both immutable Python files parse successfully. Independent collector and actual JS parent-binding repros used immutable Git blobs and mocks only. No new actual resource/process sampling or historical V5 recomputation was performed; v1's file-backed counts and limits are retained.

## Canonical LF commitments

Immutable e7b9b6e Git blobs; CRLF-to-LF only:

| Source | SHA-256 |
| --- | --- |
| evaluation/Dockerfile.browser-installed | 2b3258be11f9b5247e8722d7b64143858eb739acb2f3f8f4de4891300c7157d8 |
| evaluation/run-installed-browser-capture.mjs | e1db1c8fe8903bc01bbb39623edd013acfd792cda1b8c16fb3e35bace7d69a7e |
| evaluation/run-installed-browser-unit-tests.mjs | d7cee57111eb13243ef2165016aae956c92cf318895c32975f24418be7d7eb05 |
| extension/test/installed-browser-evidence.mjs | 6a6957c3f5bf55b48f00bfef66f70ef0128e1e0f782ff2f3f45364492249f3b0 |
| extension/test/installed-browser-evidence.test.mjs | c0571d54e6711803a001820dc74d50fa9e4367a81d75458677bc26a6299429a8 |
| extension/test/installed-browser-resources.py | 757a9a685e5fb1abf5b17f94c23959183c47b1cbf622b005ae1ba5336b556991 |
| extension/test/installed-browser-resources.test.py | 22482203c85141dad9bfcb2f8b80393b50aa848cdb9ae2e8b40615fded203d90 |

## Limits

No Docker/browser/native/runtime invocation, real process/proc sampling, signals, PII datasets/private union/rows/models/final access, tracked edit or Git mutation. Only this fresh ignored receipt was written. No installed-success, resource-maxima, native-parent-cause or scientific-model claim follows. Root owns the stable parent correction, next independent review, actual generated-codec image validation and fresh installed attempt. Stop pending that stable revision.

## Complete-commit scope clarification

The full e9bef-to-e7b9b6e path diff also contains one runner change at resourceSummary qualification (line 1766), beyond the two Python paths in the focused correction brief. It now says Chromium child identities confirmed terminated or reused during the bounded snapshot are counted as race drops, metrics never attach to replacement PID, and unreadable live identities fail. That precise string is consistent with the intended correction. No aggregate calculations or validation guards change. The earlier unchanged-aggregate statement refers to those calculations/guards; its qualification text did change and was reviewed separately here. The seven-source table already includes the correct runner digest e1db1c8f... for that change. No additional finding follows. This appended clarification preserves the original receipt prefix (SHA-256 63789c1a55d7fcfd2cd085e95303c7b4a8e912bde0d734a1115d78289c76529d); v1 remains untouched.
