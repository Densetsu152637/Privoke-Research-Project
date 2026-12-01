# Installed-browser process review v2

Verdict: CLEAR for the focused termination/reaping correction. This supersedes only the P2 in historical v1; that blocked receipt and revision remain preserved. Actual generated-codec and installed execution remain pending root.

Stable revision `e25f3095b259acf14407eb0d7542c631f558279c` compared with `fd9b59b22be0d40f1d6e11ebc95de708859b6988`; worktree D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project, branch codex/installed-browser-evidence. Reviewer gpt-6.1-sol Specialist/high, balanced ceiling, immediate manager root, no descendants. Final source head, clean status and three canonical-LF contents match committed blobs. Token telemetry unavailable.

## Resolution

The outage path still accepts matching PID/start ticks Z/X as terminated, records terminal evidence, and separately requires recovery reaping. In the cleanup path, stopOwnedProcess now directly reads stat if processIdentity cannot obtain a usable command. Same-identity Z/X is recorded and requires waitOwnedProcessReaped; same live identity propagates the read error. Only ENOENT or replaced PID/start-tick identity permits disappearance. EACCES/malformed stat do not become absence; changed identities are not signalled.

finishSession now preserves caught cleanup errors and rechecks all session_cleanup Z/X records after stops, before browser/resource/profile/socket/process cleanup completion. An empty-cmdline zombie cannot make final cleanup pass. Matching live or retained terminal identity remains failure. The existing outage reaping loop and production supervisor poll/wait are unchanged. Diff changes only the runner, evidence helper and tests; no production source, fixture/action, request join, protocol or frozen count changes. Target remains 12 first decisions + 60 warmups + 360 measured + 14 matrix = 446, with no actual-completion claim.

## Independent validation

Stable full pure suite: node --test extension/test/installed-browser-evidence.test.mjs: 18 total, 17 PASS, 0 failures, 1 SKIP (generated-codec dependencies omitted from checkout). node --check runner: PASS. Final canonical byte comparison binds these checks to e25f309.

Six immutable-source-body VM checks with all I/O/signals mocked: matching retained Z fails strict reaping; matching live unreadable identity fails; ENOENT passes; stat start-tick reuse passes; processIdentity start-tick reuse passes without signalling; EACCES propagates. All 6 PASS, real signals 0.

Two additional VM checks ran actual immutable finishSession, stopOwnedProcess and both wait functions together. Matching Z retained in proc caused final-session failure before terminal socket/process assertions; the recorded matching Z followed by ENOENT allowed those checks and cleanup completion. Both PASS, real signals 0. These exercise the consumer barrier beyond the disposition-only unit test.

Canonical LF means CRLF-to-LF only:

| Source | SHA-256 |
| --- | --- |
| evaluation/run-installed-browser-capture.mjs | bc446813f4cc6b8ad3a81bee5d6863b082d0a4adfef90e7bb3c4172a8c250bd6 |
| extension/test/installed-browser-evidence.mjs | 2282355a385cb4e1bc20ad31eaaced5fec5ff1995b12441e8cd80fdd251f651b |
| extension/test/installed-browser-evidence.test.mjs | 1184bbc56c20596312fb756b04b5bfe5b8047b771485ad874f9fd5bf6da84f49 |

## Historical receipt and limits

Historical BLOCK receipt v1 SHA-256 `49725c051c0dd0f22d7990958579de9b42402a70d8397959c350dcecdd6ce904` preserves the fd9b59b finding, immutable repro and writer transition. No old receipt was rewritten. Initial v2 reporting preflight failed before file creation because a Windows-backslash safe.directory value was not accepted; rerunning with the established forward-slash per-command setting passed, without global configuration changes.

Root's reported V4 timeout remains unproven as a zombie: this review did not observe actual proc state at failure or re-read installed logs. No Docker, browser/native/runtime RPC, datasets/models/final examples, real process signal, tracked edits or Git mutations were used. Only versioned ignored review receipts were written. Mandatory no-skip Docker codec checks and a fresh installed attempt remain root-owned. Clearance is for code only, not installed study completion or safety/performance claims.
