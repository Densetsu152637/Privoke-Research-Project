# Independent installed-browser startup-stage guard review v7

Verdict: CLEAR for the narrowed correction at `41045c23eea87ab460b8cc2a2bcede22d98ffcf8`. The sole v6 P2 is resolved. This is code clearance, not a successful installed-path or complete-cause diagnosis. Earlier review/failure receipts remain untouched.

Reviewer `/root/presence_critic`, immediate manager `/root`; configured gpt-6.1-sol Specialist/high, balanced ceiling. Stable read-only worktree `D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project`, branch `codex/installed-browser-evidence`. Exact HEAD, clean status and working CRLF-to-LF equality with Git blobs checked. Only this fresh ignored receipt written. No Docker, browser/native process, RPC, npm installation, network, model, dataset or final access. Child token telemetry unavailable.

## Final source bindings

| File | Canonical LF SHA-256 |
| --- | --- |
| `evaluation/compose.browser-installed.yml` | `1275f93773b15dfb24ec7c619578065c139e28b38f79e42f55823e2028763eb9` |
| `evaluation/run-installed-browser-capture.mjs` | `7b65600ace3085ac19105ea9a6c4afa164cddce605bd14318751b104e49befe7` |
| `extension/test/installed-browser-evidence.mjs` | `a3526864ee44f75ba5e7ec89ff99db3db3f85b5328022caba573b1630d38a228` |
| `extension/test/installed-browser-evidence.test.mjs` | `53e5b9cf5678b240ea725a5ddc169079a65e3708e99aebe8b941c9c6f846ed9d` |
| `paper/research/installed-browser-protocol.md` | `16e9f536319d6ead8d19670df2ba6fbf64bba1821a569ee335d119c1b2e10de4` |

All five bindings were recomputed from final immutable blobs, including unchanged Compose/protocol; no previous hash was merely assumed. Read the entire `f21befcb..41045c23` three-file diff and its actual consumers. Previously cleared unrelated checks were not repeated.

## Decisive correction

An explicit boolean `fixtureRequestAttempted` is initialized false once and set true at entry to `executePageRequest`, before URL construction and `page.evaluate`. It is never reset. All fixture dispatch paths use that consumer. The catch now calls `isBeforeFirstFixtureRequest(fixtureRequestAttempted)`, whose input must be a boolean and whose result excludes any attempted dispatch. Completed-record array emptiness no longer controls the diagnostic scope. Therefore a first attempted request with no completed cold/case/RPC/provider records cannot be labeled as a before-first-request diagnostic event.

No scientific/completed counters, fixed fixtures/actions, request counts, model identity checks, runtime behavior, mount configuration, isolation or failure status are changed by this correction. Setting the flag before even URL construction is conservative: any failure after dispatch-function entry prevents startup-only diagnostics rather than overclaiming their stage.

## Actual checks and limits

`node --test --test-name-pattern='startup diagnostics are disabled' extension/test/installed-browser-evidence.test.mjs`: **one affected test PASS, zero FAIL, zero SKIP**. It explicitly tests attempted=true with all completed evidence arrays empty, plus the pre-attempt false state. `node --check evaluation/run-installed-browser-capture.mjs`: PASS. Independent static consumer binding checked true-before-URL-before-page-dispatch, exact catch use, one false initialization/one true assignment and no reset. Stable source hashes and ignored fresh receipt path checked.

No material blocker remains in this narrow correction. The root-owned updated-image strict generated-codec test and fresh installed study remain pending. The prior saved noexec diagnostic establishes an execution barrier for the installer-generated launcher; no residual launch cause is ruled out by source review. No installed 446-request, forwarding/cancellation, timing/resource, deployment-safety or protected-final success claim follows from this clearance.
