# Installed-browser resource phase handoff

Implementation branch: `codex/browser-resource-phase-order`  
Base: `b9f14c91c1293936b13e6c6f018e574b7bb76211`  
Commit: `e25a248330529a821f468fe16779f9c69407f4e2`

The runner now treats each cold session as a bounded resource window. It starts sampling before browser startup and includes configuration, one first decision, five warmups, and thirty measured requests. A memoized finalizer stops, reaps, hashes, and validates the sampler and its terminal sidecar before the first-session enforcement matrix or any later session can run. Finalization failure prevents those phases; cleanup still runs after the finalization attempt. Sampled Chromium identities are retained on the window record for cleanup after sampler references clear. The receipt records requested monotonic window boundaries, observed first/last sample timestamps, per-window request counts, and sample-row count.

Resource CPU accounting now computes each process and cgroup counter delta within each sample file/window, then sums window deltas. It does not bridge the intentional matrix/outage/recovery gaps. Memory stays a maximum across samples/windows, never a sum. Required CPU counters remain fail-closed; missing PSS remains nullable.

The prospective protocol is versioned `installed-browser-enforcement-cost-v2`. It states that matrix/outage/recovery/teardown resource costs are unmeasured and distinguishes requested boundaries from observed sample span. The fixed accounting is 446 page requests: 442 AnalyzePrompt attempts (432 ordinary plus ten detector-backed matrix attempts, including four intentional outage failures) and four bypass requests; 438 expected successful decoded detector responses (432 ordinary plus six normal matrix responses).

Validation on the host:

- `node --check evaluation/run-installed-browser-capture.mjs` — passed.
- `node --check extension/test/installed-browser-evidence.mjs` — passed.
- `node --test extension/test/installed-browser-evidence.test.mjs` — 26 tests, 25 passed, 1 skipped because source checkout omits extension npm dependencies/generated runtime codec.
- `python extension/test/installed-browser-resources.test.py` — 24 passed.
- `git diff --check` — passed before commit; worktree clean at handoff.

No Docker or browser run was performed. Existing V1–V8 failures remain historical and unchanged; this commit does not establish V9 behavior.

Two proposed changes were rejected by automatic approval review and were not applied. First, accepting monotonic timestamps beyond JavaScript's safe-integer range was rejected as weakening exact representability; the existing safe-integer guard remains. Second, moving Chromium identity extraction after sampler shutdown was rejected because a stop/reap failure could then lose required cleanup identities; extraction remains before sampler state is cleared.
