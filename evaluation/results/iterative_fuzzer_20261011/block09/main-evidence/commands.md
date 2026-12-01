Commands used PowerShell7.6.5 at C:/Program Files/PowerShell/7/pwsh.exe, ErrorActionPreference=Stop and native exit capture. Docker calls requested escalation and the docker prefix. Numerical release verification was performed by the frozen versioned entrypoint. No retry or phase replay was issued.

Released main (once; exit0; stdout/stderr in resume-r3/main.log):

```powershell
docker compose -p privoke-im09-20261012 -f evaluation/results/iterative_fuzzer_20261011/block09/compose.json -f evaluation/results/iterative_fuzzer_20261011/block09/resume-r3/compose.json --profile manual run --rm --no-deps -T --entrypoint python controller /evidence/resume-r3/entrypoint.py main --release /evidence/resume-r3/main-release.json
```

Existing-byte export (once; exit0; export.log / export.exit.txt):

```powershell
docker compose -p privoke-im09-20261012 -f evaluation/results/iterative_fuzzer_20261011/block09/compose.json -f evaluation/results/iterative_fuzzer_20261011/block09/resume-r3/compose.json --profile manual run --rm --no-deps -T --entrypoint python controller /evidence/main-evidence/export_existing.py
docker compose -p privoke-im09-20261012 -f evaluation/results/iterative_fuzzer_20261011/block09/compose.json --profile manual ps --all --format json
```

The R3 override uses task-scoped UID0 with existing fuzzer audit mounts read-only; output writes are limited to block09. Export performs no RPC or model computation. The resource inventory is saved in resources.json. Earlier warmup/canary commands, causal failures, recovery diagnostic transport commands and exits are preserved in their immutable versioned evidence directories.

Offline terminal accounting (once; exit0; seal.log / seal.exit.txt), with PYTHONDONTWRITEBYTECODE=1:

```powershell
python evaluation/results/iterative_fuzzer_20261011/block09/main-evidence/seal_result.py
python evaluation/results/iterative_fuzzer_20261011/block09/main-evidence/seal_manifest.py
```

These read already-saved task records and pinned source bytes only. They do not load model constructors, evaluation endpoints, assessment/final keys, gradients or inference functions. Cheap progress and fixed checkpoint reporting also read saved task records only. One initial terminal display used an incorrect result subdirectory and one compact display accessed an absent zero-count dictionary key; both failed before any mutation/model dispatch and were corrected as read-only displays. They do not change physical accounting or numerical outcomes. The final terminal accounting check itself passed without retries.
