# AU3 six-model FRESH execution — ready plan, not executed

Owner/acceptance: root. Executor paths are frozen at commit `965005646a5874dde60232e5f3dd0d53e52eb786`. Run: `evaluation/results/audience_v3_20261013/runs/cpu-02`, models: `models/experiments/audience_v3_20261013/runs/cpu-02`. Protocol SHA256 `ba7f39909edeb404b233df8a9ae5871d43ade43a4ac62a11a66640c830afc71d`; source closure `d5230944e2fc2f747d70e5a26cfbfccd603ec6636c35ecdd50d6ba307e321f47`. This record was prepared while quality fit runs. It does not open FRESH, launch a server or authorize scoring.

## Required prior acceptance and freeze

All three full fits, all six selected/terminal exports, independent actual Torch2.12/Torch2.11 NEW VAL16 captures, CPU RNG/model/AdamW checkpoint audits and preserved independent BEFORE/ORIGINAL assets must pass. Root independently accepts all three `training-audit/<tier>.json` hashes and creates `postfit-acceptance.json`:

```json
{"status":"accepted","study_id":"audience_v3_20261013","protocol_sha256":"ba7f39909edeb404b233df8a9ae5871d43ade43a4ac62a11a66640c830afc71d","training_audits":{"efficient":"actual audit hash","balanced":"actual audit hash","quality":"actual audit hash"}}
```

Freeze using the training environment, because this action revalidates full AdamW/checkpoint mechanics under the admitted training version. It performs the built-in all-tier audit/seal; this is a required current-artifact gate, not a test-suite rerun or FRESH prediction:

```powershell
& 'evaluation/.venv-v3-encoder/Scripts/python.exe' -B evaluation/run-audience-v3.py freeze-test --results 'evaluation/results/audience_v3_20261013/runs/cpu-02'
```

Expected `comparison/registry.json` has exactly `before-efficient,before-balanced,before-quality,after-efficient,after-balanced,after-quality`. BEFORE resolves CURRENT EN3 selected copies; AFTER resolves AU3 selected exports. The complete selected+terminal/checkpoint/native raw inventory remains sealed even though only selected artifacts are scored. Root checks the registry and writes `test-acceptance.json`:

```json
{"status":"accepted","study_id":"audience_v3_20261013","protocol_sha256":"ba7f39909edeb404b233df8a9ae5871d43ade43a4ac62a11a66640c830afc71d","registry_sha256":"actual comparison/registry.json hash"}
```

Do not create either acceptance before root review, and do not infer permission from this plan. No model, tier, epoch, threshold or recipe can be selected/refit from FRESH results.

## Maintained host import paths

Run from `D:/Git Repositories/Privoke-Research-Project`. Set process-local PYTHONPATH for each independent shell before client/server commands. The comparison imports generated gRPC clients before calling its own repository validator, so explicit paths avoid a known early import failure. No dependency installation or regenerated clients are needed.

```powershell
$env:PYTHONPATH = @('D:/Git Repositories/Privoke-Research-Project/evaluation','D:/Git Repositories/Privoke-Research-Project/shared/python','D:/Git Repositories/Privoke-Research-Project/extension/client-runtime/generated','D:/Git Repositories/Privoke-Research-Project/extension/client-runtime','D:/Git Repositories/Privoke-Research-Project/services/privoke-fuzzer/src','D:/Git Repositories/Privoke-Research-Project/services/pretrained-v3/src') -join [IO.Path]::PathSeparator
```

## Exact native artifact lifecycle, repeated for each of six entries

Use one loopback server at a time, fixed port50381 and one dedicated interactive exec session (`tty:true`) per entry. Start the session using `exec_command`, retain its returned session ID, and keep it alive until that entry's accuracy command completes. No other model is allowed to share this port. Root must confirm the prior owned server session has terminated before launching the next; do not rely on a venv redirector PID or kill unrelated workloads.

For the first entry, native CPU server:

```powershell
& 'evaluation/.venv-v3-study/Scripts/python.exe' -u -B evaluation/audience-v3-server.py --repository 'D:/Git Repositories/Privoke-Research-Project' --results 'evaluation/results/audience_v3_20261013/runs/cpu-02' --name before-efficient --port 50381 --ready-file 'evaluation/results/audience_v3_20261013/runs/cpu-02/server-ready/before-efficient.json'
```

The ready file is written only after strict native2.11 preflight, all-tier registry validation, exact registered asset loading, eval/no-grad and successful loopback bind. Before scoring, compare `identity`, `registry_sha256`, `source_closure`, `training_disabled=true`, `native_inference=true`, actual `environment.torch_threads=4`, deterministic=true and Torch2.11.0+cpu against the selected registry entry. Ready `pid` is the actual Python runtime PID for provenance; process visibility from another sandbox can be unavailable. The server CLI sets all thread environment values4 and the native service checks requested sole layer4/model/checkpoint, empty hints and absence of presence gating. Fit/status RPCs remain disabled.

In a second host exec shell, with the process-local PYTHONPATH above, run:

```powershell
& 'evaluation/.venv-v3-study/Scripts/python.exe' -B evaluation/run-audience-v3.py evaluate-test --results 'evaluation/results/audience_v3_20261013/runs/cpu-02' --name before-efficient --target '127.0.0.1:50381' --ready-file 'evaluation/results/audience_v3_20261013/runs/cpu-02/server-ready/before-efficient.json'
```

Wait for client exit0 and `comparison/models/before-efficient/complete.json` with requested1560, registry hash and matching summary hash. Retain stdout/exit statuses in per-entry ignored logs. The exact requests, responses/transport failures, timings, terminal records and separate TRAIN warmups live in `comparison/models/<name>/{rows,warmup}`. No prior PH3/EN3 DEVELOPMENT score is imported.

Then send Ctrl+C (`write_stdin` with `chars="\u0003"`) to THAT OWNED interactive server session; wait for it to terminate and retain its final output/status. A controlled KeyboardInterrupt exit is expected shutdown, not a scored request. The server's `finally` calls gRPC stop(grace2). Do not launch the next artifact while that session remains alive. If terminal control does not stop it, report/root-reconcile that owned process rather than guessing a host PID or starting overlapping servers.

Repeat the same server/client commands, replacing BOTH `--name` and ready-file basename in this fixed order:

1. `before-efficient`
2. `before-balanced`
3. `before-quality`
4. `after-efficient`
5. `after-balanced`
6. `after-quality`

Ready filenames are unique per entry and immutable; each server serves only its exact manifest. Keep a lifecycle ledger `{entry,server_session_id,ready_sha256,runtime_pid,client_command,client_exit,complete_sha256,controlled_stop_status}`. The ledger supplies concrete server ownership and shutdown evidence without process-name-wide cleanup.

## Failure and resume boundaries

AU3-owned invoke/audit wrappers preserve invalid sole-layer/native-identity responses as terminal incorrect cases with raw protobuf, actual layers/metadata, reason and timing. Transport failures also remain incorrect. Reissuing a command against the SAME still-running server/same ready record reuses matching complete row records without another RPC; complete outcome+timing reservations can reconstruct a missing terminal record. A reservation without enough outcome evidence must stop for reconciliation, never blind replay. Server restart changes PID/readiness bytes and must not overwrite the original ready proof; a failed server/lifecycle requires root review rather than silently manufacturing the old identity/ready evidence. Never rerun error cases selectively to improve a score.

No hidden retries, alternate layers, audience hints, product-pipeline flags, threshold adjustments, baseline substitutions or test-dependent tuning are permitted. Report every execution/identity/transport error in the appropriate denominator; do not claim a missing response executed semantics successfully.

## Final raw audit and expected deliverables

After all six entry completion records, use the same host client import paths:

```powershell
& 'evaluation/.venv-v3-study/Scripts/python.exe' -B evaluation/run-audience-v3.py audit-test --results 'evaluation/results/audience_v3_20261013/runs/cpu-02'
```

Expected `comparison/analysis.json` and `comparison/raw-inventory.json` reconcile9360 NEW accuracy requests (6x1560), imported_accuracy_cases0, plus24 separate TRAIN warmups. Report exact sensitivity/visibility/category/packed/action/joint metrics, all visibility confusion/recall including P4/P3, category macro/micro/per-category support, contextual-sensitive recall/clean specificity, per-model under/over distance sums AND affected-case counts, paired correctness and harm deltas with error denominators, and both prespecified family/expression cluster sensitivity intervals. Latency is descriptive native batch1 RPC timing, with successful count/median/p95; no controlled speedup/SLA claim. Root independently reviews raw/count outputs before final docs/paper tables and same-branch publication.
