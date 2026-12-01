# Installed-browser resource-phase source review v1

Verdict: **BLOCK** at frozen `e25a248330529a821f468fe16779f9c69407f4e2`, `codex/browser-resource-phase-order`, base `b9f14c91c1293936b13e6c6f018e574b7bb76211`. Full four-path diff read. Exactly the four assigned paths changed, author worktree clean and HEAD confirmed after checks. Approved design receipt rawSHA `c13cca86043819bdce8b386e6502497b1f75c35c6978f36f89394fce77f6d0fd` read fully; handoff read fully. Python sampler remains unchanged at canonicalLF `07d6ffbb9228fdb773c8eb534620562f941c502db4aa114bfef8a180908ce5c2`.

## Material findings and smallest corrections

### P1: unresolved sampler closure permits intentional teardown and loses its finalizer

Actual runner `evaluation/run-installed-browser-capture.mjs:1351–1360` sends sampler SIGTERM then awaits Promise.race. A close/reap timeout throws before saving a terminal/unknown-close record or clearing the active sampler. `finishSession:1304–1348` invokes `finalizeResourceWindowBeforeCleanup`; helper `extension/test/installed-browser-evidence.mjs:507–515` always proceeds to cleanup after finalizer rejection. Cleanup disables the detector, stops owned runtime processes and closes Chromium while sampler closure remains unknown, then clears currentResourceWindow/finalizeCurrentResourceWindow at1343–1344. This violates the approved stop/reap-before-intentional-transition boundary.

Independent bounded synthetic probe executed the actual source-extracted production `stopSampler` and `finishSession` in a Node VM, with a never-resolving samplerClosed promise, an immediate synthetic timeout and injected inert cleanup callbacks. No process/browser/signal was executed. Results: primary finalization fails; sampler remains retained; detector-disable/runtime-stop/browser-close callbacks execute before known sampler closure; first cleanup does receive the retained sampled browser identity. Calling actual finishSession again succeeds because its memoized failure and window pointer were cleared, while sampler remains retained. Thus fallback cleanup can cease representing the unknown sampler. The first timeout still makes the run fail; this is a lifecycle/terminal-evidence gap, not evidence of false complete V9 output.

Smallest correction: record close failure/unknown state and preserve it independently of session cleanup; use a bounded sampler-only emergency termination/close wait before intentional monitored-process teardown, preserving the original timeout as the primary failure. If reaping remains unproven, block that teardown/next phase and retain a failed/unknown terminal record for root-owned container disposal. Do not replace/reset the failed finalizer before real sampler quiescence is established; a later cleanup call must not report success while that sampler is unresolved. Add an actual consumer regression with never-closing/late-closing sampler, checking close evidence, no monitored-process teardown before quiescence, failure preservation, no restart and no successful fallback masking. Macro callback tests saying 'close-reap-hash-validate' do not exercise this branch.

### P2: singleton CPU observations are represented as measured zero

`extension/test/installed-browser-evidence.mjs:517–602` permits a one-sample window, computes first==last cgroup delta0 at582, and initializes each process delta0 and adds last-first for a single observed identity. There is no observation-count/span qualification. Empty windows also return cgroup delta0 (although final runner role/file coverage later prevents complete evidence).

An independent probe invoked the actual source-extracted `resourceSummary` with a synthetic one-row sample file containing all four required roles and valid positive RSS/startticks/CPU plus null PSS, then invoked the actual `assertCompleteResourceEvidence`. It accepts that integrated summary, with cgroup delta0 and all process deltas0. A singleton counter has no observed CPU interval and cannot establish measured zero.

Smallest correction: require at least two distinct increasing samples for each window's cgroup CPU interval; represent singleton per-process CPU delta as null/unmeasured with observation counts/span. Required roles must have a valid observed interval before completed cost evidence; optional short-lived native-host singleton CPU remains unmeasured rather than fake zero. Preserve null PSS and memory sampled maxima. Add singleton/empty and mixed singleton/multi-observation cases using the real summary consumer; do not reject optional PSS.

### P2: declared maximum sample interval is not checked

The same helper checks only strictly increasing exactly representable timestamps (`534–538`), without the assigned maximum500ms gap bound. Independent real resourceSummary + assertCompleteResourceEvidence probe accepts two otherwise valid samples1,000,000,000ns apart. It still labels sampling interval100ms. This does not meet the retained500ms cadence requirement.

Smallest correction: reject per-window consecutive observed timestamp gaps above500,000,000ns, and record maximum observed gap/span; cover boundary, over-boundary, equal/reversed/unsafe timestamps. Keep the existing safe-integer guard and no tolerance relaxation. These are pure evidence checks, not a claim that an actual installed run has exhibited the synthetic gap.

## Verified corrections and checks

- Memoized finalizer is genuinely used by the real loop before first matrix and by cleanup; its rejected promise is reused rather than running a fresh resource window. Successful close/sidecar/count/phase validation precedes matrix; cold window requested boundaries and observed timestamps are kept separate. Sampler starts before browser startup/configuration and first decision/5warmups/30measured counters remain fixed.
- Actual retained Chromium identities are captured before stopSampler can clear samplerPath and retained on the resource window. Actual failure-path probe confirmed first cleanup received that identity. Profile/PID/starttick absence guards and matrix-born owned-process cleanup remain in source. This is not actual process-absence proof.
- Per-window CPU differences remove the excluded inter-window gap: supplied test checks cgroup100->110 and300->310 totals20, process1->1.1 and3->3.1 totals approximately0.2. Memory is a sampled maximum, never a sum. Counter missing/negative/decreasing checks remain strict.
- Actual real-summary consumer probe with null required RSS is rejected by assertCompleteResourceEvidence; the summary helper's permissive memory accumulation does not silently clear required role evidence. PSS null remains optional. Strict sampler before-stat/while-metrics process identity/required-exit handling was not changed.
- `node --check evaluation/run-installed-browser-capture.mjs` and `node --check extension/test/installed-browser-evidence.mjs`: PASS. `node --test extension/test/installed-browser-evidence.test.mjs`:26 total, **25 PASS,1 generated-codec dependency SKIP**,0fail. No npm install. Python sampler tests unchanged and not rerun in this focused review; author24PASS is not independently claimed. Actual mandatory generated-codec/Linux integration and V9 installed execution remain root-owned pending gates.
- `git diff --check <base> <tip>`: PASS. Exact4-path diff and clean worktree verified. No Docker, browser, native/runtime execution, raw captures/RPC bodies, datasets/models/locked/final access, network or tracked-source writes.

## Source and scope bindings

| Path | Raw SHA256 | Canonical LF SHA256 |
|---|---|---|
| evaluation/run-installed-browser-capture.mjs | 1b4cfaeddda82265af36af5308398293111a3e62d7c2ba30ead7c34b16c9c283 | 0daf4c503e07afc0f7240a27f69fc5f47ea2afeb8d27fbe1be0fd01c35e9503a |
| extension/test/installed-browser-evidence.mjs | a314b137212404947b985e23e2d63412fc2e8ff2bfc5151006f3d21452e973da | 7655495887d740060fafcecb9fd0d92f1078c02f9a15b6437b05a1c4d1bd60ff |
| extension/test/installed-browser-evidence.test.mjs | 5c293070dba5aa39e98980f6baa2037229f0a1e7cfd234dff2b0e518b2636419 | 155be9df985eae1453d60eef06cf367e838664fe8b3535648fed93b14062fabb |
| paper/research/installed-browser-protocol.md | dedcb70c9bd9145ddce832d472dda2ef996f8a8188084b1e2f12b0fe9cd18465 | cd97671c9349d828713c2f53a5f82bc3f707825fea98aa8f0d64e040b1cdac16 |

Canonical LF replaces CRLF bytes with LF only; no source rewritten. Protocol changes to `installed-browser-enforcement-cost-v2` correctly exclude matrix/outage/recovery/teardown resources. Fixed446page requests =442AnalyzePrompt attempts (including4intentional failures) +4bypass;438successful decoded responses remain expected, not observed by this review. V1–V8 remain FAILED under historical scope and are not reclassified. Short-lived native-host sampling compatibility remains unproven.

The handoff reports two automatic-review rejections left unapplied: safe-integer relaxation and identity extraction after stop. Source confirms both safer guards remain. Approval-review logs were not independently accessed; no permission request or rejected operation was attempted here.

Code corrections must pass focused independent re-review, root strict preflight/build and a fresh installed run before any cost/enforcement completion claim. This source review supplies no performance outcome, deployment/default safety or human truth claim. Token telemetry unavailable. Writes stopped after receipt.
