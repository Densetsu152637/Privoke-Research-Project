# Installed-browser V9 startup diagnosis

## Finding

V9 failed during the fourth cold session's startup identity wait. The strongest source-aligned explanation is a configured detector restart while the runner changes the fresh extension profile from its default cloud setting to the local test stack. That explanation is a high-confidence inference, not a proven runtime cause: the private sampler terminal sidecar deliberately stores only exception type and frame locations, not the exception message that distinguishes the exact process-identity failure branch.

The run itself is unambiguously failed and must remain so. The terminal record identifies the sampler error as `RuntimeError` from `_termination_disposition` at `installed-browser-resources.py:162`, reached through `_processes` and `sample`. The safe startup diagnostic expected detector PID 2497/start ticks 8960062 but observed only detector PID 2421/start ticks 8959841 in 12 samples; the supervisor identity was observed 22 times. The fourth resource file had 26 samples and did not finalize. The receipt retains three completed cold sessions, 90 measured requests, 118 RPC records, three finalized resource windows, no unknown sampler quiescence, and a failed overall status. The top-level container proof confirms exit 1 and the V9 image/source binding. No raw provider prompts or RPC request bodies were read.

## Why the planned restart is plausible

In a fresh extension profile, `settings.js` defaults `useLocalStack` to `false` (`extension/src/settings.js:20`). The background worker calls `restoreEnabledRuntime()` on startup (`extension/src/background.js:22–24`); the runtime-control queue serializes that startup restoration and later settings operations. The runner then explicitly sends `UPDATE_SETTINGS` with `useLocalStack: true` during the measured startup window (`evaluation/run-installed-browser-capture.mjs:585`). `applySettings` detects a changed destination while enabled and calls `restoreConfiguredRuntime` with the new settings (`extension/src/background.js:65–76`). That helper sends the new `useLocalStack` value in `SetRuntimeEnabled` (`extension/src/runtime-lifecycle.js:3–16`). The supervisor's `set_enabled` stops its current child when the requested stack differs, updates its child environment, and starts the replacement (`extension/runtime-supervisor/src/runtime_supervisor.py:130–135`).

The V9 process sequence is consistent with this lifecycle: the supervisor was stable, detector 2421 appeared and persisted for 12 samples, then a later status reported detector 2497. The sampler's strict core-process policy turns an observed detector identity exit/reuse during that transition into a fatal `RuntimeError` (`extension/test/installed-browser-resources.py:159–162, 165–235`). The current diagnostic cannot establish whether the detector was already intentionally stopping, exited between its enumerated and fresh reads, or suffered an unrelated failure. That distinction remains unresolved without richer bounded process-transition evidence.

## Smallest scientifically aligned correction proposal

Keep configuration, process replacement, first decision, warmups, and measured requests inside the same cold resource window. Do not move setup outside the window or silently drop sampler identity errors. Instead make the one deliberate startup destination transition an explicit, bounded lifecycle record:

1. Before sending the settings update, capture the current detector PID/start ticks and the already-verified supervisor identity; record that the runner is requesting the `useLocalStack` destination change. After `waitRuntimeReady`, capture the final detector PID/start ticks and verify it is a new child of the same supervisor with the expected detector command and owned listener.
2. Pass that exact predecessor/final identity pair to the sampler through a private, one-shot startup-transition control record. The sampler continues recording the predecessor's valid counters, emits a safe transition/exit record, and continues collecting the replacement. It may tolerate only the exact predecessor exit/replacement explicitly authorized by the runner during this startup operation. Unplanned detector exits, PID reuse outside that pair, supervisor change, invalid metrics, counter/timestamp/cadence failures, and sampler errors remain fatal.
3. Bind the final active detector identity into the resource-window summary and require its own distinct-time CPU interval, in addition to the existing every-window role coverage. Keep prior and replacement process intervals separate; include both in window CPU totals and retain both RSS peaks. If the replacement cannot be sampled and verified before the existing startup identity deadline, fail the run with a typed, safe transition diagnostic rather than declaring the old process to be the active runtime.

This preserves the real browser-launched native-host path, cold-profile boundary, startup cost, and strict identity evidence while allowing the intended local-stack reconfiguration. It does not excuse arbitrary core-process churn or relax the fixed 12-session, five-warmup, 30-measured-request, 14-probe protocol. If the root prefers to eliminate the planned restart instead, that requires a separate reviewed change to extension startup configuration/initialization; do not seed or prewarm a profile outside the declared cold window as a workaround.

## Provenance and limits

- Source revision inspected: `29a2301e9fbd7d4e7d407f1a20d93d3f7e113198`; root worktree was clean during the read-only inspection.
- V9 terminal proof SHA256: `0bd1e3d34593ba4686489181a868687454702b26156452310b2bce6d1e3f55aa`.
- V9 receipt SHA256: `0d3285c35a8d1f048faae06590cc07b7bf1bb7a0ece9b2268d602bc16e4bd2b8`.
- Fourth-session resource JSONL SHA256: `78e322a980618f3c2bc132327ca9cc8af662f105e7ca037fc012d33f5425b611`; sanitized terminal sidecar SHA256: `d7110e513641749ded7bb56d47e68e2f7284ff84ef281dac1710275504f75269`.
- Inspected bounded metadata and synthetic-only process/cgroup rows; did not inspect request bodies, prompts, other runs, real-user data, model artifacts, or final evaluation files. No Docker/browser/process/network execution or source/Git edits were performed.
- V1–V9 remain failed. This is a diagnosis/proposal, not a validated fix or evidence that V9 classification/cost measurements are complete.
