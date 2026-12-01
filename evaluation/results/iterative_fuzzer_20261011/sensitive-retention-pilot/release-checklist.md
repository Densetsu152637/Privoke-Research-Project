# SR01 pilot root release checklist

This is an unrun command/schema reference, not authority. Only `/root` writes
release/acceptance/trust files under `protocol-review/`. Every numerical release
is separate. No release is supplied by the preflight package.

All commands below use PowerShell 7, `-NoProfile`, the existing checkout, no pulls,
and project `privoke-sr01-pilot-20261012`. Run Docker with the required host
escalation. No prior images/volumes are removed. No endpoint, assessment, detector
pipeline, historical response or guard-field6 decoding is authorized.

1. Root accepts the whole stable preflight and fills the teacher release from
   `release-schema.json`, using the actual hashes in `preflight-result.json` and
   `harness-pins.json`. `expires_at_unix` must still be future at dispatch.

   ```powershell
   docker compose --project-name privoke-sr01-pilot-20261012 --project-directory 'D:/Git Repositories/Privoke-Research-Project/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot' -f 'D:/Git Repositories/Privoke-Research-Project/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot/compose.teacher.json' run --rm --no-deps teacher
   ```

   This exact service runs `python -B /repo/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot/teacher.py --release /repo/evaluation/results/iterative_fuzzer_20261011/protocol-review/sr01-pilot-teacher-release.json`, network none. It starts the exclusive 7200s clock before imports/construction, records each profile construction before its sole helper call, and records every attempted/completed reference row. No warmup, teacher replay, fit or service launch occurs in this phase.

2. Root reviews genuine `execution/teacher-result.json`, all three actual reference
   and manifest files, eligible counts and 20/20 groups. Root writes
   `sr01-pilot-trusted-manifests.json` and independently installs
   `sr01-pilot-trust.env` with exactly these three genuine values:

   ```text
   SR01_QUALITY_TRUSTED_MANIFEST_SHA256=<genuine quality manifest SHA256>
   SR01_BALANCED_TRUSTED_MANIFEST_SHA256=<genuine balanced manifest SHA256>
   SR01_EFFICIENT_TRUSTED_MANIFEST_SHA256=<genuine efficient manifest SHA256>
   ```

   Angle-bracket text is explanatory and must never be installed. The acceptance
   binds this file's SHA and actual reference/manifest/K/teacher commitments.
   Compose passes its three pins to the controller and each matching fuzzer and
   runtime. Manufactured manifests are never genuine training trust.

3. Root separately authorizes pure bootstrap with `numerical_release:false`,
   `pure_bootstrap_authorized:true`, and the already-running clock/trust bindings.

   ```powershell
   docker compose --project-name privoke-sr01-pilot-20261012 --project-directory 'D:/Git Repositories/Privoke-Research-Project/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot' --env-file 'D:/Git Repositories/Privoke-Research-Project/evaluation/results/iterative_fuzzer_20261011/protocol-review/sr01-pilot-trust.env' -f 'D:/Git Repositories/Privoke-Research-Project/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot/compose.bootstrap.json' run --rm --no-deps bootstrap
   ```

   It invokes `fit_runner.py bootstrap --release /repo/evaluation/results/iterative_fuzzer_20261011/protocol-review/sr01-pilot-bootstrap-release.json`, network none. It creates six stores/catalogs once with raw ORIGINAL parameters/config/version, the repaired effective float32 identity, accepted genuine release and fixed policy. No model, service, RPC or numerical work runs. Root accepts the exact six SHA/checksum/identity tuples in `sr01-pilot-bootstrap-acceptance.json` before any fit.

4. Root releases included six canaries only after reviewing remaining clock and
   startup/fit reserves, binding exact bootstrap acceptance and setting
   `feasibility_accepted:true`.

   ```powershell
   pwsh -NoProfile -File 'D:/Git Repositories/Privoke-Research-Project/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot/stage.ps1' -Stage canary
   ```

   The wrapper resolves all 25 services, verifies retained image tags/IDs, runs
   `controller authorize --stage canary --release /repo/evaluation/results/iterative_fuzzer_20261011/protocol-review/sr01-pilot-canary-release.json` before service startup, starts only the 24 isolated services with `up -d --no-build --pull never --wait --wait-timeout 90`, and records actual container image IDs. It then runs `controller readiness` and `controller run` with the same stage/release. All controller one-offs use `run --rm --no-deps` on the internal project network. Readiness adds six parameter-only identity RPCs; there are no scoring/model warmups. Each actual fit is dispatched once through the bounded production requester. The wrapper stops its selected services in `finally`, preserving catalogs, receipts and journals.

5. Root reviews actual canary rows, publication observations, unknown accounting
   and elapsed scope. The forecast is a projection of dispatch through post-fit
   snapshot/audit; it excludes before-snapshot, startup and root review and is not
   a worst-case bound. Root may separately release the remaining twelve within
   the original clock, binding `canary-result.json` and accepted bootstrap.

   ```powershell
   pwsh -NoProfile -File 'D:/Git Repositories/Privoke-Research-Project/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot/stage.ps1' -Stage remaining
   ```

   CURRENT/catalog state must equal the prior actual canary result. No reset,
   replay, replacement seed or fit extension is allowed. Any unknown outcome or
   durable HALT prohibits another dispatch. Root owns final acceptance and any
   later cleanup; block10's pending volume deletion remains separately pending.

The raw provenance auditor parses historical/new request field framing, excludes
field6 before protobuf parsing, checks complete untouched request/response/header
bytes and raw dictionaries, and joins exact response/publication tensors to the
durable receipt and streamed/catalog CURRENT. It uses policy/trace/source
validators; it never calls `validate_candidate_route`, whose full-request parser
would decode field6. Source authority is the pinned
`training/full_adam_evidence.py:139–163,196–210` contract. First ORIGINAL hinge
step1 parity must be present and pass. The later-fit maximum-hinge witness is the
accepted sufficient proof; values below its all-row maximum threshold leave the
original per-row criterion unresolved. No extra forward is used to resolve it.
