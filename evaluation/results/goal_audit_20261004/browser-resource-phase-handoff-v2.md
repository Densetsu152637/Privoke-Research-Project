# Installed-browser resource phase handoff v2

- Base: `e25a248330529a821f468fe16779f9c69407f4e2` on `codex/browser-resource-phase-order`.
- Result: `bf0a2077e06701adde2b567bb97286f78944c45d`.
- Owned tracked paths: `evaluation/run-installed-browser-capture.mjs`, `extension/test/installed-browser-evidence.mjs`, `extension/test/installed-browser-evidence.test.mjs`, and `paper/research/installed-browser-protocol.md`.

The sampler finalizer now has one memoized stop attempt. It waits 10 seconds for graceful closure, requests one emergency kill, then waits 2 seconds for the child `close` event. The timeout remains a measurement failure even if the emergency kill is reaped. If closure remains unconfirmed, the runner retains sampler identity and paths, records `samplerClosure.quiescenceUnknown`, blocks the matrix and monitored teardown (including provider/certificate cleanup), and keeps the receipt failed. A late confirmed close permits cleanup but cannot make the window pass.

Resource summaries now compute CPU deltas per window and per PID/start-tick identity only when that identity has at least two observations in a window. Singleton native-host or short-lived Chromium processes report a null CPU delta with sample/interval count and span; null PSS remains allowed. Every resource window needs at least two cgroup observations, strictly increasing safe-integer timestamps, and adjacent observed gaps no greater than 500 ms. The summary retains the observed span and maximum gap; required role CPU intervals and the cgroup interval are validated before completion. The protocol now documents the cadence and quiescence rules. Workload and phase counts are unchanged.

Checks on the committed checkout:

- `node --check` passed for the runner and both changed evidence modules.
- `node --test extension/test/installed-browser-evidence.test.mjs`: 31 total, 30 passed, 1 skipped, 0 failed. The skip is the generated-runtime-protobuf test because npm dependencies/generated extension codec are absent in this source checkout.
- `python extension/test/installed-browser-resources.test.py`: 24 passed. The sampler implementation was not changed.
- `git diff --check` passed before commit; commit contains only the four owned paths.
- No Docker, browser, live runtime, model, dataset, or network execution was performed. Root's isolated Linux/browser validation remains required; V1–V8 failures remain historical failures and are not reclassified.
