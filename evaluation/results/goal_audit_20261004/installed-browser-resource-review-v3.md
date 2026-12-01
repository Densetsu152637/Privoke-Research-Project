# Installed-browser resource review V3

Verdict: CLEAR for the bounded parent-provenance correction; installed execution remains unverified in this review.

Reviewed immutable revision `fbf626afcbfb0b064416de19bbebf6cf18daa1f0` against blocked V2 revision `e7b9b6ed253adc325d3be3fb7ac3ddbc3bd93b45`, branch `codex/installed-browser-evidence`, worktree `D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project`. Prior V2 receipt SHA256 `943f8333ec092f8421c331179146015d4f0bb5f9c160ab7376b794cdb07ad710` is preserved. The diff changes only the resource collector and its Python tests. Worktree clean and all consumed source bytes matched the immutable Git blobs after canonical LF normalization at reporting checkpoint.

## Decisive checks

- Collector `extension/test/installed-browser-resources.py:183–210` obtains parent PID and parent stat before metrics, then repeats child parent PID and parent stat after the child identity/metrics bracket. Parent start ticks are emitted only for equal parent PIDs with two available, matching parent tick snapshots. Parent disappearance, replacement, or a changed parent PID produces null provenance rather than a replacement parent's identity. Existing child stat/start-time checks, fresh RSS/CPU reads, root/non-Chromium rejection, and only nonroot Chromium race-drop permission are unchanged. Malformed or unreadable live parent stat still propagates fail-closed from the existing strict parser.
- Five independent in-memory mocks ran the immutable actual `_processes()` consumer and then the immutable actual JS `assertNativeParentBinding` helper: stable parent; reparenting during first parent stat lookup; parent replacement during final parent stat lookup; unavailable first parent stat; unavailable final parent stat. All five passed. Required native child start ticks, RSS and CPU remained intact and race-drop counters remained empty in every case. Stable parent alone matched direct binding; all four uncertain cases emitted null parent ticks and failed direct binding against a valid numeric Chromium PID/tick identity. No process enumeration, /proc reads, browser, signals, or runtime execution occurred in these probes.
- Actual runner consumer `evaluation/run-installed-browser-capture.mjs:1159–1200` uses this helper and records direct attestation only when a sampled native row binds to a sampled Chromium PID/start ticks. Null parent provenance selects the already documented inferred-launch mode; it does not create a direct observation or falsely reject all permissible inferred launches. These are bounded observations of an identity/relationship, not an atomic guarantee that a parent remains alive after the final read. A later reparenting while the same previously observed parent identity remains valid does not invalidate that earlier observed relationship.
- Evaluation-owned `evaluation/run-installed-browser-unit-tests.mjs` invoked with an in-memory host path adapter (Linux interpreter path mapped to `C:/Python313/python.exe`, no source changes): Python 12 PASS; Node 18 total, 17 PASS, 1 generated-protobuf codec SKIP because extension npm dependencies are absent in this checkout. The Python suite uses the existing psutil stub when that dependency is absent. Initial independent probe import reported `ModuleNotFoundError: psutil`; rerun used an explicit mocked psutil module and passed all five cases. This is not validation of live psutil or Linux /proc behavior. Mandatory strict generated-codec/Docker checks remain root-owned and unrun here.

No remaining material blocker found in the changed scope. No fixture/action/count/protocol, production process reaper, cleanup, or model changes are present in this correction. Historical V5 remains FAILED: its 10 invalid Chromium start-tick rows are not retroactively assigned a race disposition or converted into a successful measurement.

## Canonical LF source commitments

- `extension/test/installed-browser-resources.py`: `c3fc6baf7161d91326d671c7812af1b8c0b37ca518a3875a2703f64797f93642`
- `extension/test/installed-browser-resources.test.py`: `7c3f751fb92b5f65503d7f47b942115f57127e03df88f854ad4db77d46eb5025`
- `extension/test/installed-browser-evidence.mjs`: `6a6957c3f5bf55b48f00bfef66f70ef0128e1e0f782ff2f3f45364492249f3b0`
- `extension/test/installed-browser-evidence.test.mjs`: `c0571d54e6711803a001820dc74d50fa9e4367a81d75458677bc26a6299429a8`
- `evaluation/run-installed-browser-unit-tests.mjs`: `d7cee57111eb13243ef2165016aae956c92cf318895c32975f24418be7d7eb05`
- `evaluation/run-installed-browser-capture.mjs`: `e1db1c8fe8903bc01bbb39623edd013acfd792cda1b8c16fb3e35bace7d69a7e`
- `evaluation/Dockerfile.browser-installed`: `2b3258be11f9b5247e8722d7b64143858eb739acb2f3f8f4de4891300c7157d8`

Scope: independent source and mocked-consumer review only. No Docker, native host, installed browser, RPC, actual process metrics, dataset/model access, or Git mutations. Root retains integration and actual execution ownership. Reviewer token telemetry unavailable.
