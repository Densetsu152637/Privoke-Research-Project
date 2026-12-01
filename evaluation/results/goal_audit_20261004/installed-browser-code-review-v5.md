# Independent installed-browser execution-order correction review v5

Verdict: CLEAR for the bounded correction review at `18f195f2b63c7902e45d343a1b4d414552108efc`. The actual first-run temporal-dead-zone and missing cleanup helper failures are addressed in source. This does not establish a successful installed-browser retry. Earlier receipts and failed runtime evidence are unchanged.

Reviewer `/root/presence_critic`, immediate manager `/root`; configured gpt-6.1-sol Specialist/high, balanced ceiling. Stable read-only worktree `D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project`, branch `codex/installed-browser-evidence`. Exact HEAD, empty porcelain status and current CRLF-to-LF equality with immutable blobs checked. Only this ignored receipt written. No Docker, browser/native process, RPC, npm installation, model, candidate data or final access. Child token telemetry unavailable.

## Source and observed failure bindings

| Corrected source | Canonical LF SHA-256 |
| --- | --- |
| `evaluation/run-installed-browser-capture.mjs` | `0e1e2c82e7021971b4bd1323c465154b2f047d66feaec43c0ac6efb3e084b954` |
| `extension/test/installed-browser-evidence.mjs` | `dc047f97778da2441e6269c80912c248d21b617f9d37178fde757c9c8ab96aa0` |
| `extension/test/installed-browser-evidence.test.mjs` | `625dbc33889e0c7ca96daaaeb11690d0f016bdde7d919cb25362c2f325481a67` |

Read the entire three-file `9fd08eca..18f195f2` diff, runner invocation/class initialization and cleanup/scanner consumers, v4 receipt, and the allowed terminal/failure fields of the actual failed run.

Root terminal summary `installed-browser-terminal-v2.json` SHA-256 `63a2b4711150ed650ab645536063ef7326aa9284c56d0c926353badaf8fc6366` joins the untouched failed receipt at `evaluation/results/installed-browser-results/run-2026-10-04T02-08-39-202Z-fec63d6d/receipt.json`, SHA-256 `4f46d1efb8d07e35a2e1bc53767b024422a745ce482118cb7405194b9ba39230`. That run has zero completed cases and zero completed cold sessions. It failed with `Cannot access 'CdpObserver' before initialization`; cleanup recorded `waitNoProcessContains is not defined`. In-container process/listener cleanup was not verified. The root summary records zero remaining isolated-project containers and unchanged existing serving containers; these are root-owned read-only observations, not reviewer live checks. Failed evidence is not recast as successful enforcement, timing or cleanup evidence.

## Decisive corrected behavior

- The former top-level try/catch/finally is inside `async function runStudy()`. Its sole invocation, `await runStudy();`, is at EOF after the `CdpObserver` class declaration and all module initialization. Earlier references to that lexical class therefore execute after class initialization. The previously accepted error receipt, failure status, cleanup failure collection and nonzero exit behavior remain inside the same wrapper.
- `finishSession` now resolves its existing `waitNoProcessContains(profilePath, 10_000)` call to a defined helper. The scanner only reads process metadata and returns matching PID/start-tick/command-hash identities; it never signals or kills a process. It uses the internally generated current profile path and rechecks the profile fragment in the identity's reread command before accepting a match. Cmdline/identity ENOENT races are tolerated; other read failures propagate. Unrelated commands and changed commands are excluded.
- The wait helper has an explicit deadline and maximum sleep bounded by remaining time. Empty matches return success; persistent matches throw on timeout. Existing `finishSession`/outer finally preserve a thrown cleanup error in the failed receipt and nonzero exit. No arbitrary process adoption/killing, fixture/count/action/model-identity changes or scientific result changes were introduced.

## Actual checks

`node --check evaluation/run-installed-browser-capture.mjs`: PASS.

`node --test --test-name-pattern='profile cleanup waiter|study starts only' extension/test/installed-browser-evidence.test.mjs`: **two affected tests PASS, zero FAIL, zero SKIP**. These exercise disappearance/timeout and verify one deferred study invocation after the class declaration. They do not execute the installed browser.

Independent pure synthetic extraction of the actual scanner additionally passed known-profile identity return, unrelated-command exclusion, cmdline and identity ENOENT races, filtering a reread command that changed, and propagation of EACCES. A synthetic fixed-clock waiter timed out at its 100 ms deadline. Zero live calls/process operations. Stable source hashes and failed-receipt hash join checked.

No material blocker remains in this focused correction. Previous code-review scope is retained without repeating unrelated cleared checks. The root must rebuild with the mandatory no-skip generated-codec check and run a fresh isolated output before making any installed-path, 446-request, resource/latency or successful cleanup claim. Source correctness and synthetic tests do not replace actual native/browser lifecycle evidence.
