# Independent installed-browser resource-collector review v1

Verdict: BLOCK at immutable e9bef, with three material identity/omission-boundary corrections required. Root redirected the sole writer after findings; this receipt preserves e9bef, not any later in-progress correction. Reviewer gpt-6.1-sol Specialist/high, balanced ceiling, immediate manager root; no descendants; usage telemetry unavailable.

Revision `e9bef180b813842ddd07310dccc19baa6e397640`, compared with `e25f3095b259acf14407eb0d7542c631f558279c`; worktree D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project, branch codex/installed-browser-evidence. Full seven-file diff read; no production source or installed protocol change. Instructions AGENTS/research/coding/git/validation and relevant Evaluation/browser/supervisor contracts apply.

## Consequential findings

**P1: metrics are not bound to one immutable process identity.** `extension/test/installed-browser-resources.py:114-146` first caches psutil process.info (PID, command, create_time, memory and CPU), then independently reads current /proc start ticks once. It never checks expected creation identity/is_running or binds fresh metric reads between matching start-tick reads. PID replacement between enumeration/metrics and stat can therefore emit old command/RSS/CPU/create_time under the replacement start tick. Parent identity and PSS may also come from a later lifetime. Numeric completeness checks accept this row; adding startTicks to aggregation keys does not repair its provenance. Smallest fix: validate the enumerated object's creation identity and stable PID/start ticks around metric collection; refuse or explicitly handle confirmed old-child disappearance rather than emitting mismatched metrics. Require actual _processes tests for replacement and successful stable collection.

**P2: omission permits profile roots, not just Chromium children.** `resources.py:127-137` permits any role=='chromium' with absent stat to be dropped. It does not exclude `chromium_root_ids`; the emitted profile-root flag is computed only later. This exceeds the approved child-only exception and can silently omit required root evidence. Smallest fix: restrict counted drop to a confirmed vanished non-root Chromium descendant; vanished roots/non-Chromium identities must fail. Test the actual _processes branch for child/root/required-role cases.

**P2: parser does not validate process framing/identity.** `resources.py:80-96` takes field 19 after the final ')' without checking the stat PID against the requested PID, validating PID/name/state framing, or rejecting negative ticks. A sufficiently long mismatching/malformed stat can return an integer as valid identity. Negative ticks are later rejected as missing by aggregation, but the parser still violates its claimed fail-closed contract; mismatching positive PID framing can pass numeric checks. Smallest fix: validate exact requested PID and complete stat framing plus nonnegative valid start ticks; add long-malformed/wrong-PID cases, not only truncation.

## Independent immutable consumer repros

Executed immutable collector bytes in an in-memory module with psutil and all process/proc operations mocked; no real process inspection/signals. Actual _processes emitted an old cached create_time/RSS/CPU/command with replacement start ticks despite the fake enumerated process reporting no longer running. Actual _processes also dropped a confirmed absent profile root and reported chromium:1 race. Actual _start_ticks accepted both mismatching PID framing and negative ticks. Aggregate assertions all passed, demonstrating the gaps; no raw real data was used.

The new Python test file exercises only _start_ticks. It does not execute _processes, role/drop accounting or the production sample consumer, so it cannot establish the requested collector behavior.

## Tests / unaffected guarantees

Immutable-source Python helper suite: 4 PASS, 0 skips, loaded via the immutable Git blob. Immutable affected JavaScript resource-validation test: 1 PASS, 0 skips, using immutable helper bytes. Immutable runner syntax check: PASS. Full initial-worktree JavaScript suite returned 18 total, 17 PASS, 1 generated-codec dependency SKIP; initial Python file command returned 4 PASS. Root subsequently redirected the writer, so immutable checks/repros are the final revision-bound evidence; no moving source was used for them.

Strict RSS/CPU/start-tick and cgroup missing counters, optional null PSS, partial resource-summary preservation/failure status and the process-reaping correction remain intact. Race counters are qualified, summed into the receipt and restricted to chromium by aggregate validation. Docker copies the new test; the unit wrapper runs it after successful JS tests and propagates nonzero/abnormal termination. Frozen 12 first-decision + 60 warmup + 360 measured + 14 matrix = 446 case/actions/counts remain unchanged. No production reaper, runtime policy, models or serving stack changed.

## Permitted historical V5 evidence check

Read only the allowed V5 receipt/resource logs at run-2026-10-04T03-27-09-470Z-05f1ae16. Receipt raw SHA-256 `ec87999035fdfdf64cc8f698276b2f4ace9676ac73bbd1eb98b83fa013127aa7`, status failed. All 12 resource-file hashes match its commitments. Independent raw aggregation: 1,025 sample rows; 10 null/invalid Chromium start-tick process rows across 7 logs. The receipt's missingStartTicksSamples also sums to 10, rather than the author's reported 11. Required-role RSS/CPU missing counts and cgroup missing counts are zero. Receipt contains 12 cold sessions, 360 measured case records, 14 matrix records and 442 RPC events. Cleanup flags sessionProcessesAndListenersVerified/providerFixtureClosed/certificateDirectoryRemoved are true, with zero cleanup failures. This file check does not independently verify removed Docker resources.

The failed V5 remains failed. Its old logs did not capture an exit state or confirm disappearance for the missing identity rows. No retrospective race-drop conversion or lifecycle-cause proof is supported. Historical missing-identity explanation is source-backed inference only. No installed success or qualified resource maxima are promoted by the new code.

## Canonical LF source commitments

Immutable Git blobs; CRLF-to-LF only:

| Source | SHA-256 |
| --- | --- |
| evaluation/Dockerfile.browser-installed | 2b3258be11f9b5247e8722d7b64143858eb739acb2f3f8f4de4891300c7157d8 |
| evaluation/run-installed-browser-capture.mjs | f631f5b0ac269b62ed7516854a05d2028c2e2382d6fa6eab7b89367da145b408 |
| evaluation/run-installed-browser-unit-tests.mjs | d7cee57111eb13243ef2165016aae956c92cf318895c32975f24418be7d7eb05 |
| extension/test/installed-browser-evidence.mjs | 6a6957c3f5bf55b48f00bfef66f70ef0128e1e0f782ff2f3f45364492249f3b0 |
| extension/test/installed-browser-evidence.test.mjs | c0571d54e6711803a001820dc74d50fa9e4367a81d75458677bc26a6299429a8 |
| extension/test/installed-browser-resources.py | 1e926b53116db090b050884fa12b4c702b040677d61634e3902a625a1fae788b |
| extension/test/installed-browser-resources.test.py | 82f9dd14d0808189c307deb72b0c0c109ab4d2efa632d43db668a742e866c780 |

Unchanged installed protocol canonical LF SHA-256: `16e9f536319d6ead8d19670df2ba6fbf64bba1821a569ee335d119c1b2e10de4`.

## Scope / next gate

Only this fresh ignored receipt was written; no tracked source/Git mutation, Docker/browser/native/runtime call, actual proc sampling, arbitrary signal, datasets/PII/models or final access. Actual V5 reads were confined to the exact permitted receipt/resources paths; output remained aggregate counts/hashes. Root owns stable corrections, review, mandatory no-skip image tests and any fresh installed attempt. Stop pending that stable correction; no in-progress code clearance.
