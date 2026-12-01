# Independent installed-browser mount/diagnostic correction review v6

Verdict: BLOCK on one P2 startup-diagnostic stage guard at `f21befcb5837d00ab77b1545a218a0fa0487e00f`. The executable temporary mount corrects a verified execution barrier; no successful installed run or complete single-cause diagnosis is inferred. Earlier review and failed-run receipts are preserved.

Reviewer `/root/presence_critic`, immediate manager `/root`; configured gpt-6.1-sol Specialist/high, balanced ceiling. Stable read-only worktree `D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project`, branch `codex/installed-browser-evidence`. Exact HEAD, clean status and current CRLF-to-LF equality with immutable Git blobs checked. Only this ignored receipt written. No Docker, browser/native process, RPC, npm install, network, model, dataset or final access. Child token telemetry unavailable.

## Exact corrected source bindings

| File | Canonical LF SHA-256 |
| --- | --- |
| `evaluation/compose.browser-installed.yml` | `1275f93773b15dfb24ec7c619578065c139e28b38f79e42f55823e2028763eb9` |
| `evaluation/run-installed-browser-capture.mjs` | `52573b975ef3ba76f80d0188ff0fb4970ac4b7a373a69cb22199a95cdbd9b99d` |
| `extension/test/installed-browser-evidence.mjs` | `3c2e504bff7baf6521e7e70fb24950fc46965a18c3baa66e0d8accbffc889648` |
| `extension/test/installed-browser-evidence.test.mjs` | `8f227646c255825e6cf6665b6dc5d406e5b8ff3dbb0b00c777c123eb5264a591` |
| `paper/research/installed-browser-protocol.md` | `16e9f536319d6ead8d19670df2ba6fbf64bba1821a569ee335d119c1b2e10de4` |

Read the entire five-file `18f195f2..f21befcb` diff, actual diagnostic/preflight consumers, prior v5 receipt and allowed aggregate failure/provenance artifacts. No fixture, action, request-count or production implementation changes are in this diff.

## Sole material finding

**P2 — empty completed-evidence arrays do not establish before-first-request scope.** The new `runStudy` catch enables diagnostics when completed cold records, measured case records, RPC events and provider captures are all empty. `executePageRequest` may already have dispatched the first fixture request and then fail before terminal RPC/provider evidence or completed records are appended, such as an observer failure during that first call. The arrays can remain empty in that state, yet the collector unconditionally records `stage: before_first_fixture_request`. This breaks the explicitly startup-only diagnostic boundary and misattributes the stage. It does not establish actual prompt disclosure or an actual post-dispatch diagnostic occurrence in the prior failed run.

Smallest correction: set an explicit fixture-request-attempted flag immediately before page request dispatch and permit this diagnostic collector only when no attempt has occurred. Preserve the existing completed/scientific counts and fail status. Add synthetic checks that a pre-dispatch failure permits diagnostics but a first dispatch attempt with zero completed records does not. Root agreed this scope correction is required; reviewer made no source changes.

## Other scoped checks

- The actual preflight runs after the standard installer and before browser launch. Launcher mode bits and the most-specific matching `/proc/self/mountinfo` mount are checked; unavailable mount evidence or `noexec` fails. Mount parsing exposes only mount point/filesystem/options, not backing sources. The new Compose `/tmp:size=4g,mode=1777,exec,nosuid,nodev` applies execution to the whole ephemeral `/tmp` mount, as the corrected protocol accurately states. Root filesystem remains read-only, network mode none, zero published ports and dedicated output-only bind remain unchanged. No executable-serving volume or manual launcher is introduced.
- Supervisor-log capture reads at most 128 KiB from its tail and closes the file handle. Summary retains a bounded digest, byte count/truncation, traceback basenames/line/function, exception class, constrained missing-module token and fixed startup indicators. Source lines and full exception messages are not retained by this summary. File evidence is presence/size/mode/hash. Diagnostics capture errors retain only their type. The stage guard, rather than this bounded representation, is the remaining issue.
- `node --test --test-name-pattern='supervisor startup diagnostics|native launcher mount evidence' extension/test/installed-browser-evidence.test.mjs`: **two affected tests PASS, zero FAIL, zero SKIP**. They check bounded/redacted summary, mount selection/noexec and fail-closed executable/unavailable mount cases. `node --check evaluation/run-installed-browser-capture.mjs`: PASS. Generated codec was not executed by this filtered host run.

## Actual prior failure scope

Reviewed root-owned v3 evidence hashes: preflight `f070fdba69ff56e9a7455371d77dae53da4a87bbdb3a7572c93f888984f999b1`, live-container record `9fc31b1a7f9ef4093da80836e70f2455b4fd565e3b22dbe223099acc4840049c`, terminal `e1832cc6582b0210880825246adab520960c920eac6c04cf07f09407e3b905d7`. The untouched failed receipt `run-2026-10-04T02-27-31-126Z-66c0acc2/receipt.json` SHA `28eeb192a18dfdb942dc82651dce70aec1bf8b22c3fe5bf19efecab50113bda0` matches the terminal receipt commitment. It records native host exit during settings setup, zero cases/cold sessions/RPC records, failed status, verified cleanup and no cleanup failures. No installed forwarding or timing result was completed.

Preflight records 12 strict Docker tests passed with zero skips for that prior image, `sha256:e7cdd3cccdc38e7eb9f8f7607b38d8b5d804243d79c74c05deb3685c7ccb44af`; its live-container record reports network none/read-only/zero ports and the sole dedicated output bind. Root's saved native-mount diagnostic log SHA `3b2d18aa4225d8378f5c4e38c709cdeb11f14c04b60a34870378d257bc7bc7e1` records both `/tmp` and `/run` as noexec with native data under `/tmp`. Root owns the diagnostic one-off's exit/cleanup observations; reviewer made no live checks. This verifies an execution barrier for the standard installed launcher. It does not prove that no additional launch cause remains, or that changing the mount alone completes the experiment.

After the single guard fix, mandatory updated-image strict build and actual fresh isolated installed/native execution remain root-owned and unverified here. No accuracy, performance, deployment safety, real-provider or protected-final conclusion follows from this code review.
