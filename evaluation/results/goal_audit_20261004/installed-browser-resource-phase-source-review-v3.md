# Installed-browser resource-phase source review v3

Verdict: **CLEAR for the bounded source correction** at `e34016eb91b2964f7f7d1bfd74fb63928c915064`, parent `bf0a2077e06701adde2b567bb97286f78944c45d`, original base `b9f14c91c1293936b13e6c6f018e574b7bb76211`. Branch `codex/browser-resource-phase-order` in `D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project` was clean and exacttip confirmed before and after checks. Full four-path bf0-to-e340 diff reviewed. Prior V1/V2 BLOCK receipts are preserved. This is source review plus inert synthetic host execution, not installed-browser evidence. No Docker, browser, real signals/process sampling, raw captures/RPC bodies, dataset/fixture/model/final access, network, source or Git mutation.

## Two V2 findings resolved

- `extension/test/installed-browser-evidence.mjs:395-399,640-671` records qualified physical-identity intervals by role in each window and requires an interval for xvfb, chromium, supervisor_bridge and detector in every window. An interval requires at least two observations for the same role/PID/start-tick key and a strictly positive, exactly representable time span. Global intervals cannot hide a missing or singleton required role in another window.
- `extension/test/installed-browser-evidence.mjs:596,608-612` rejects duplicate physical PID/start-tick rows within each sample, including different claimed roles, before they can manufacture a second observation. Existing strictly increasing sample timestamps and at most500ms adjacent gaps remain required. The actual Python producer remains unchanged and emits one row per enumerated process identity.
- `evaluation/run-installed-browser-capture.mjs:1925-1938` reports required_role_missing_window_interval when a role lacks coverage in a window. cpuIntervalWindows is role-window coverage, not the number of intervals for each particular PID. Per-identity cpuIntervalCount/cpuSampleCount/cpuSampledSpanNs and null CPU remain the appropriate process measurement fields; optional singletons cannot fill required-role coverage. Protocol paragraph42 now states the same scope.

## Independent actual-consumer checks

The production resourceSummary function was extracted from the actual stable runner and executed in a VM with the actual summarizeResourceCpuWindows and assertCompleteResourceEvidence helpers, inert in-memory JSONL/readFile callbacks and synthetic identities only. This did not run the orchestration or any real processes.

- Twelve windows, each two distinct100ms observations, all four required roles: PASS,48 qualified role-window intervals. Cgroup counters100->110,300->310 and corresponding later windows sum120 across12 windows, excluding the inter-window counter gaps. Optional native-host and Chromium-child identities observed once per window retain null CPU, zero intervals/span and null PSS despite twelve aggregate observations.
- Eight independently constructed negatives: for each of the four required roles, remove both observations or retain one observation in a single window while eleven other windows remain valid. All8 reject via the actual completeness consumer; the production summary retains the missing-window reason.
- Duplicate same-role and different-role physical PID/start-tick rows in one sample: both2 cases reject through the actual production summary.
- Five integrated regression probes reject equal sample times, a500000001ns gap, a missing required RSS value, an invalid required start tick and a missing required CPU value. PSSnull remains accepted.

## Previously closed lifecycle and required-process guards retained

The full corrective runner diff changes only resourceSummary; the stopSampler/stopSamplerOnce/finishSession/runStudy consumers are unchanged from bf0. Read-only inspection and existing actual-source VM tests confirm the bounded graceful10s/one emergency termination2s/actual-close path, unknown-quiescence retention and preventMonitoredTeardown gate, no cleanup reset/retry and emergency-reaped measurement failure remain. Inert VM tests execute real consumer functions; no real signal was sent. Required RSS/starttick/finite CPU, sampler terminal close/hash validation, retained browser identities and strict profile/owned-process absence checks are unchanged. The Python sampler identity/parent guard source was read and its unchanged canonical LF hash verified; no Python test rerun is claimed.

## Executed checks

- `node --test extension/test/installed-browser-evidence.test.mjs`:32 total, **31PASS,1 generated-codec dependency SKIP**,0fail,115.3044ms. The skip says extension npm dependencies are omitted from this source checkout. No install or stub supplied.
- `node --check` runner/helper/test: all3 PASS. `git diff --check bf0a2077e06701adde2b567bb97286f78944c45d e34016eb91b2964f7f7d1bfd74fb63928c915064`: PASS. Exacttip/clean status rechecked. Full correction changes only the assigned four paths.
- Independent actual-consumer probe: PASS valid12-window case;8 coverage negatives,2 duplicate negatives and5 strict-guard negatives rejected as required. No actual measurement is inferred from these tests.

## Source bindings

Working-tree RAW bytes and canonical LF SHA256 are below. Canonical LF replaces CRLF with LF only. These are the exact files used in host checks; root must separately bind integrated/baked bytes and actual images.

| Path | RAW SHA256 | Canonical LF SHA256 |
|---|---|---|
| evaluation/run-installed-browser-capture.mjs | 5271f71ad2253526fa423dd1ab7f0a5505e30b8759574cbc31e17f3e3ca03916 | eaf101f15d214f18fdc6a47bf37b85a71bcf1ce5e9bfb5fa4092b1c75eea3c29 |
| extension/test/installed-browser-evidence.mjs | 0d07c592faf5f84822d8a6c56bf2d7018fa4756be92f3a517a3683b5604a681f | f51ce5ffa2afb11c96e6bffb2b22e414ec046337279a4860e275652a2f4bb849 |
| extension/test/installed-browser-evidence.test.mjs | 5850b7be908e7319d4aa75c8db53b0de56bc960109cfb31e88f3122ae283a0c7 | 1c2f8b32069f834d60b122c2eb589e3e40916b0fd072273610d77dc9c7da9d42 |
| paper/research/installed-browser-protocol.md | 541d3bd45876f25f699e8e0c12582603f3aa05b17253edfb5be77bcc2e3d9b59 | e33fc8887f441491a8cefaa894b7394e354764e751615ed3aaffd329e3d1fae2 |
| extension/test/installed-browser-resources.py | 49f01c0228e5ba2e668eddb6d555f4e19a6d436b155cd88b6d76979f74189cb9 | 07d6ffbb9228fdb773c8eb534620562f941c502db4aa114bfef8a180908ce5c2 |

Handoff V3 rawSHA256: `240b5a2c98d78ad651a02b9963250932183124c099d3aeb831ee920fcac50c39` independently verified. Preserved V2 review rawSHA256: `6b0dc374b8ccf66afed44e91343f9a9aec916206957d3a8399162382d4536bda` independently verified.

Fixed12 sessions,5 warmups,30 measured requests/session and14 matrix cases are unchanged:446 page requests =442 AnalyzePrompt attempts (including4 expected outage failures) +4 bypasses,438 expected successful decoded responses. Startup/warmup/measured resource windows exclude matrix/outage/recovery/teardown costs. Historical V1-V8 remain FAILED; no retrospective reclassification, native-host compatibility, latency/resource improvement, deployment/default safety or scientific performance claim. Root owns mandatory generated-codec Linux checks, integration/build and fresh actual V9. Token telemetry unavailable. Writes stop after this fresh receipt.
