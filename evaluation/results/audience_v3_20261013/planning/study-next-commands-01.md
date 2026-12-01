# AU3 next bounded milestone commands — held for root acceptance

All commands run from `D:/Git Repositories/Privoke-Research-Project`. Current admission candidate is `preparation-admission-candidate-01.json` SHA256 `aaa5e1dda391bfb198cfeac63f96836f6e2d6e2664a61ed21820aa0255ecf109`; source inventory/closure is `d5230944e2fc2f747d70e5a26cfbfccd603ec6636c35ecdd50d6ba307e321f47` (175 files). The candidate and exact data/pilot hashes were verified without loading a model, running inference, opening FRESH payloads, or changing tracked sources.

After independent final pilot review, root creates a SEPARATE `planning/preparation-admission-accepted-01.json` with the candidate fields and `status="accepted"`, adding final review evidence to `evidence_files` if desired. Root owns acceptance. The existing candidate remains immutable. If any executable source changes, closure and admission must be regenerated/reviewed before use.

Prepare, after explicit root admission/GO:

```powershell
& 'evaluation/.venv-v3-encoder/Scripts/python.exe' -B evaluation/run-audience-v3.py prepare --repository 'D:/Git Repositories/Privoke-Research-Project' --results 'evaluation/results/audience_v3_20261013/runs/cpu-01' --models 'models/experiments/audience_v3_20261013/runs/cpu-01' --data-manifest 'evaluation/results/audience_v3_20261013/data/release-07/manifest.json' --admission 'evaluation/results/audience_v3_20261013/planning/preparation-admission-accepted-01.json'
```

Expected durable protocol: `evaluation/results/audience_v3_20261013/runs/cpu-01/protocol.json`, with sibling `bindings.json`, retained `source-bytes/` and `preparation-acceptance.json`. Models and copied independent parents/ORIGINALs are under `models/experiments/audience_v3_20261013/runs/cpu-01/{initials,originals}/<tier>`. Prepare loads TRAIN9360/NEWVAL1560 and verifies bytes but does not run a forward pass.

Root then writes `evaluation/results/audience_v3_20261013/runs/cpu-01/probe-acceptance.json` with exact fields `status="accepted"`, `study_id="audience_v3_20261013"`, `protocol_sha256=<actual prepared protocol SHA256>`. Three genuine probes, sequential CPU4 deterministic, each a single64-row TRAIN optimizer step plus32-row NEWVAL evaluation and serialization parity:

```powershell
& 'evaluation/.venv-v3-encoder/Scripts/python.exe' -B evaluation/run-audience-v3.py probe --results 'evaluation/results/audience_v3_20261013/runs/cpu-01' --tier efficient
& 'evaluation/.venv-v3-encoder/Scripts/python.exe' -B evaluation/run-audience-v3.py probe --results 'evaluation/results/audience_v3_20261013/runs/cpu-01' --tier balanced
& 'evaluation/.venv-v3-encoder/Scripts/python.exe' -B evaluation/run-audience-v3.py probe --results 'evaluation/results/audience_v3_20261013/runs/cpu-01' --tier quality
```

Outputs `probe/{efficient,balanced,quality}.json` bind protocol/acceptance/identity, real gradients/component changes, validation subset, native CPU reload parity, timings and actual environment. Probe candidates under `models/.../probes/<tier>` remain separate from fit initials. Actual full-fit resource projection should use these observed timings and checked memory/disk before root prefit acceptance. No CUDA allocations or workload changes are planned.

This milestone ends after all three probes and their evidence handoff. No fit command is authorized by this record. Full fits require separate root `prefit-acceptance.json` bound to all three probe hashes. FRESH remains sealed until all three fits, all six selected/terminal exports/native audits, complete registry freeze and root test-opening acceptance.
