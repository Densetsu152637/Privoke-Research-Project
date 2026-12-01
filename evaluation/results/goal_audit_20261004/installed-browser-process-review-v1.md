# Installed-browser process review v1 (historical blocked revision)

Verdict: BLOCK, one P2 strict cleanup gap in immutable fd9b59b. Root has since authorized the sole writer's correction e25f309; that correction is not cleared by this historical receipt.

Scope: `fd9b59b22be0d40f1d6e11ebc95de708859b6988` versus `41045c23eea87ab460b8cc2a2bcede22d98ffcf8`, including 580535f and fd9b59b. Reviewer: gpt-6.1-sol Specialist/high, balanced ceiling, immediate manager root. No descendants; telemetry unavailable. Instructions AGENTS/research/coding/git/Evaluation and the existing installed-browser protocol apply.

## Finding

`evaluation/run-installed-browser-capture.mjs:1392-1403` changes `stopOwnedProcess` to use `waitOwnedProcessTerminated` for session_cleanup. That wait accepts same-PID/same-start-ticks Z/X as exited (1532-1551). `finishSession:1253-1257` then drops the tracked identity. The recovery reaping loop at 1320-1323 checks only '*-outage' operations. Final scan at 1478-1493 uses cmdline, so it cannot find the known zombie once its cmdline is empty. Thus a cleanup receipt may pass while the previously owned identity has not been reaped. Closed listeners do not close this gap.

Smallest fix: keep all known identities until direct stat checks establish absence or start-tick replacement; retain strict failure on matching live or terminal identity for final cleanup. Inspect stat even if processIdentity cannot obtain a zombie cmdline, propagate non-ENOENT failures, and add a cleanup test for matching Z until absence/reuse. Do not alter production reaping or accept Z as final absence.

An independent Node VM ran the actual immutable fd9b59b source bodies for stopOwnedProcess, waitOwnedProcessTerminated, assertNoOwnedProcesses and scanOwnedProcesses with all I/O/signals mocked. Expected PID 452/start ticks 100 received matching Z stat and empty cmdline. The termination wait recorded session_cleanup/exited/Z; final command scan passed. Aggregate result: matching_Z_accepted_then_command_scan_passes; real signals 0. The immutable-source repro was repeated after the writer transition and passed identically. An earlier harness attempt failed because a POSIX path-suffix fixture did not handle Windows path.join; fixing that review-harness dispatch did not change implementation source.

## Cleared scope

The new classifier rejects malformed stat, treats the matching live identity as running, distinguishes matching Z/X termination from old identity replacement, and does not consider same-identity Z reaped. Outage SIGTERM retains pre-signal PID/start-tick/command checks. Outage recovery polls the production supervisor then requires recorded Z/X identities to be absent/replaced before accepting recovered ownership/listeners. Terminal/timeout evidence is added to success/failure receipts. Detector ownership retains exact PID/start ticks/parent and entrypoint. Production supervisor remains unchanged; status/stop uses Popen.poll and terminate uses wait with kill/wait fallback. Frozen fixtures, actions, counts and protocol were unchanged: 12 first decisions + 60 warmups + 360 measured + 14 matrix = 446.

## Validation and revision transition

Two newly added synthetic tests were run directly from immutable Git blobs using the actual immutable evidence helper: 2 PASS, 0 SKIP. Immutable runner syntax: node --input-type=module --check with blob bytes on stdin PASS.

The full worktree test command earlier returned 17 total, 16 PASS, 1 generated-codec SKIP (missing checkout extension npm dependencies). A final worktree source-hash guard subsequently failed before receipt creation because root had redirected the sole writer upon the finding. Therefore those worktree results are preserved as observations, not strictly attributed to immutable fd9b59b. This receipt uses immutable commit blobs for its final hashes/repro/focused checks. No previous receipt was overwritten. The new e25f309 correction is reviewed separately in v2.

Canonical LF source hashes (CRLF to LF only):

| File | SHA-256 |
| --- | --- |
| evaluation/run-installed-browser-capture.mjs | ee53271575695039256bfa7793f755f68069b84dbe55f1cdfd72a3eb23257737 |
| extension/test/installed-browser-evidence.mjs | c9eaab0b96064faf6ffa0b52a189e211de6cff4dac66cc25da64a7d5996396eb |
| extension/test/installed-browser-evidence.test.mjs | 2dcc322c933c827719c0f66ef6db3da77d185cc3cdae9b175c5e0e2afc8dfff2 |

## Limits

Root reports V4 failed after 1 cold session, 30 measured cases and 39 successful RPCs, timeout waiting for owned PID 452, with teardown verified. This review did not re-read actual installed-run logs or observe proc state at that timeout. Zombie attribution is source-backed inference, not actual process-state proof. No Docker, browser/native/runtime invocation, arbitrary signal, dataset/model/final access, source edit or Git mutation was performed. Only this ignored receipt was written. Root owns integration and actual generated-codec/installed validation.
