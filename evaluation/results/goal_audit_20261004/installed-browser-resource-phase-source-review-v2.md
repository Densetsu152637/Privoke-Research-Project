# Installed-browser resource-phase source review v2

Verdict: **BLOCK**, two bounded CPU observation/coverage checks, at immutable `bf0a2077e06701adde2b567bb97286f78944c45d`, parent `e25a248330529a821f468fe16779f9c69407f4e2`, original base `b9f14c91c1293936b13e6c6f018e574b7bb76211`. Full four-path corrective diff/source consumers and tests reviewed. Author was stopped; clean worktree and exacttip confirmed during review. Root authorized follow-up author correction after findings; subsequent counterexamples and hashes were pinned to exactbf0 Git blobs loaded in memory. Immutable V1 BLOCK receipt `f92dd0f8d98c6c0e929de8a4d019ccee1fd9be533b0ca927b1c5551f8c3ee5a5` remains unchanged. No Docker/browser/process/signals/actual captures/RPC bodies/data/models/final/network/source/Git mutations.

## P2: required role CPU coverage is global rather than per window

`extension/test/installed-browser-evidence.mjs:404–408` requires one measured identity interval per required role across the aggregate. `summarizeResourceCpuWindows:631–639` correctly omits a singleton window's CPU interval but combines measured windows into the same process identity; `evaluation/run-installed-browser-capture.mjs:1923–1933` then sets cpuUnmeasuredReason=null whenever that aggregate has any finite delta. Window summaries record cgroup/cadence but no required-role interval coverage. A valid prior window therefore hides an unmeasured required-role window within an otherwise complete twelve-session receipt.

Independent actual-consumer counterexample pinned to bf0: twelve synthetic window files, each two distinct100ms samples and all required roles with finite positive RSS/ticks/CPU/nullPSS. Persistent Xvfb has two samples in eleven windows but only the first sample in one window. Actual source-extracted resourceSummary + actual assertCompleteResourceEvidence accepts it. Summary reports12windows, Xvfb23samples/11CPU intervals, cpuUnmeasuredReason=null, and cgroup delta120 (twelve10-unit intervals). This is not measured Xvfb CPU for all twelve windows, and no missing-window qualification appears. Initial simpler two-window probe gave the same effect (delta0.1,3samples/1interval,nullreason). No actual sampler log is alleged to have this shape.

Root clarified the intended contract prospectively during review: each window requires valid>=2distinct-time observations for the same PID/start-tick identity in each role xvfb/chromium/supervisor_bridge/detector. Optional native-host and singleton Chromium children remain null/unmeasured and cannot fill required-role coverage.

Smallest correction: retain per-window identity interval/sample/span records or per-role qualified interval counts, enforce each required role in every window before completed evidence, and add the full12-window persistent-role singleton negative regression through production resourceSummary. Do not demand every Chromium child have an interval; a valid profile-root/other properly sampled required Chromium identity can satisfy role coverage while short-lived children remain unmeasured. Preserve role RSS/starttick/counter strictness and PSSnull.

## P2: duplicate identity rows at one timestamp fabricate a CPU interval

`extension/test/installed-browser-evidence.mjs:599–609` increments counter.count for each process row, and631 accepts count>=2 without requiring two distinct sample times for that identity. No per-sample duplicate PID/start-tick rejection exists. A duplicate optional native-host identity at one timestamp can yield measured CPU with zero span; aggregate completeness applies span checks only to the four required roles.

Independent actual-consumer counterexample pinned to bf0: restore valid required-role coverage in all12windows; add two native_host rows with the same PID/startticks to one sample, CPU counters0.1 and0.2, and no observation of that identity at another time. Actual resourceSummary + assertCompleteResourceEvidence accepts the complete summary and reports native CPU delta0.1, intervalCount1, cpuSampledSpanNs0 and samples2. The isolated helper yields the same false interval. This violates the distinct-observation contract.

The unchanged Python collector `_processes` iterates psutil process enumeration once and emits one role row for each processed identity, so duplicate physical identities within one sample are incompatible with actual producer shape. This review does not claim historical logs contained duplicates.

Smallest correction: reject a repeated physical `(pid,start_ticks)` pair within each sample before aggregation, including a repeated pair with a different role. Count/process intervals only from distinct strictly increasing timestamps and require positive observed span before any measured CPU delta. Add same-role and different-role duplicate negative tests through the real summary consumer, preserving singleton optional-process CPU=null.

## Previous lifecycle/cadence findings closed in source

- Actual stopSampler/stopSamplerOnce memoize a single graceful10s wait, at most one emergency SIGKILL request and2s wait for actual child close. Child error alone no longer resolves closure. Unresolved reaping retains sampler/path/finalizer, records unknown state and a preventMonitoredTeardown failure; repeated cleanup does not restart sampling/signaling or advance phases. Helper skips monitored cleanup for that failure; runStudy explicitly skips provider/certificate cleanup when quiescenceUnknown. Root must resolve unknown container state before disposal.
- Existing added actual-source VM consumer tests execute real finishSession/stopSampler functions with inert mocked child events/timers: unknown close blocks teardown and repeat calls; close within emergency wait permits cleanup, records emergency_reaped and preserves graceful-timeout measurement failure. No real signals/processes executed. Retained browser identities and strict profile/owned-process absence remain in source. Stop-before-matrix ordering and fixed12/5/30/14 phase counters unchanged.
- Cgroup windows require>=2 observations; exactly representable monotonic timestamps, equal/reversed/unsafe counters fail; gap500ms accepted, over500ms rejected. Single-observation processes now have null CPU/count/span qualification. Remaining coverage/duplicate issues above prevent final clearance.
- Per-window cgroup/process differences exclude unmeasured inter-window gaps; memory remains sampled maximum. Valid native/short-lived child singletons have null CPU; PSSnull remains allowed. Required RSS/ticks and missing/negative/decreasing CPU guards preserved. Python sampler unchanged canonicalLF07d6ff...; required-exit/identity source behavior not relaxed.

## Checks and immutable bindings

- `node --test extension/test/installed-browser-evidence.test.mjs`:31total, **30PASS,1generated-codec dependency SKIP**,0fail,115.0424ms. No dependency install. Node syntax checks runner/helper/tests PASS. Python sampler24PASS is author-reported and not rerun in this focused unchanged-sampler review.
- Full correction diff includes only the four assigned paths. Exacttip and clean checkout verified before author follow-up. Two independent actual-summary counterexamples executed against immutablebf0 source with inert readFile callbacks and in-memory synthetic JSONL only. Root strict Linux/generated-codec/fullV9 remain pending.

| Path | Immutable Git-blob RAW SHA256 | Canonical LF SHA256 |
|---|---|---|
| evaluation/run-installed-browser-capture.mjs | 5827e3e481a3bdeaeb41e6e5e084107ffd68ab96ce5d297ba490cd30a46b3554 | 5827e3e481a3bdeaeb41e6e5e084107ffd68ab96ce5d297ba490cd30a46b3554 |
| extension/test/installed-browser-evidence.mjs | 90eddce1cb478578ac3c5a4092b06395ff96ae80b3b32b909343b2ffb41a2d77 | 90eddce1cb478578ac3c5a4092b06395ff96ae80b3b32b909343b2ffb41a2d77 |
| extension/test/installed-browser-evidence.test.mjs | 24fc989823f79c81bb0024de1648bcd36ec5a36f5eda084559e89dc2257d4a05 | 24fc989823f79c81bb0024de1648bcd36ec5a36f5eda084559e89dc2257d4a05 |
| paper/research/installed-browser-protocol.md | de9dd895c445ee3dac6b91f2c3d409e2adcef6c8907657d1d8ce40e7b3ce07ee | de9dd895c445ee3dac6b91f2c3d409e2adcef6c8907657d1d8ce40e7b3ce07ee |
| extension/test/installed-browser-resources.py | 07d6ffbb9228fdb773c8eb534620562f941c502db4aa114bfef8a180908ce5c2 | 07d6ffbb9228fdb773c8eb534620562f941c502db4aa114bfef8a180908ce5c2 |

These are stored source bytes from exactbf0 Git objects; canonical LF replaces CRLF with LF only. No working-tree execution-byte hash is inferred after author resumed; root owns final integrated/baked bytes and image proof. Handoff rawSHA256: 8f4daf79fe67e34c512822c3856275ef36e45f40b03d9072adb4e2d244e80f60.

Protocol resource windows still exclude matrix/outage/recovery/teardown cost. Fixed446page requests =442AnalyzePrompt attempts including4expectedfailures +4bypass, expected438successful decoded detector responses. V1–V8 remain FAILED under historical scope; no retrospective success or native-host compatibility conclusion. This is bounded source/structural review, not installed execution, performance/default/deployment safety or actual data evidence. Token telemetry unavailable; writes stopped after receipt.
