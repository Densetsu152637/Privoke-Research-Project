# Frozen contextual cascade readiness audit

Read-only checkpoint: `1fcfbd52573afe69771ffa82c218df9a1d5214fd`, 2026-10-04.
Manager: root; reviewer: existing Specialist/medium worker. No Docker, model,
training, Git, or dataset mutations were performed. Only this ignored audit file
was written. Actual token telemetry is unavailable through this worker interface.

## Decision

The existing per-phase caller can execute the frozen six-pair experiment. No
change to its calibration rules, model families, protocol, or training is needed.
A small host controller is needed before live execution to own checkpoint
switches, named phase jobs, exact restoration, and durable completion/failure
evidence. The standalone caller neither installs nor restores serving artifacts.
Do not substitute the newly fitted external-data profiles: the frozen cascade
requires the original presence-profile fit below.

The initial bounded audit identified no blocking per-phase caller defect; that
conclusion is superseded by independent critic reproductions of two evidence
gaps: accepting inconsistent NOT_RUN shortcuts, and projection suppression IDs
derived from gate-zero labels. Scoped caller/test fixes are committed as
`22e3e84b025b79d9c36281f5751c9c4ab9450cfe` on
`codex/contextual-cascade-evidence-guards`, based on the checkpoint above.
Eighteen host behavior tests and source compilation passed; independent stable
commit review, root integration, and Docker checks remain pending. The initial
receipt SHA256 was `7e9f13d127449fff1649b6986745e455b62d641feeb11e44323addde2c8d1595`;
this amendment intentionally changes this ignored readiness record's hash.
Linux fit/artifact loading, generated imports, live snapshot/cache identities,
and complete Docker Image IDs still require root's container preflight. The host
fit guard passed; this does not establish a container or live inference check.

## Verified bindings

The original fit guard `privoke_eval.presence_evidence.load_frozen_fit` passed on
all three stored selections and artifacts. Its relative forward-slash artifact
locators remain compatible with the Linux `/workspace/evaluation/results` mount.

| Input | Frozen value |
| --- | --- |
| Fit root | `evaluation/results/presence_profiles_20261004_v1` |
| Fit source | `d52bf84d83addb827cc21b96f0be8ecc995bfaaa` |
| Fit protocol SHA256 | `d4c1035c42ef49b0af7992f76bc5332645f2047b3dc313b2679c58a3f14a5f75` |
| Fit manifest SHA256 | `5406a1b58d9bc49e8f36ad5da94d6f9f2f36a093ec640b67bd14922c899609b1` |
| Cascade execution protocol SHA256 | `2030fd53264bd5000775c1ddfbfd1e7dccc7267f395f89e66410b76e057ce720` |
| Original semantic checksum/version | `8390b96871c6edd00916e3a6126da1b09c19f9fdbdda8214ebe667a893e5ee2c`, `v0.3.0` |
| Current semantic checksum/version | `8c139431ba8605a3d6817d24d233cce78fc22a086fdeb3ee99702ada86c80015`, `v0.3.0+train.1` |
| Original support bytes SHA256 | `dcacb490bf19cf771fe4084e7f3484d83daee040609c496c1aef04f0da779b51` |
| Current support bytes SHA256 | `e4363fc47b0b4663f92d923842e2bfe635b0d7b2b165c9cd4a8fb2f4a7e66d93` |
| Validation968 SHA256 | `d2d0c538e49f5bbc7a8f85887b9b8cfddb188a5ab9aae55c69ce26ae932be6d1` |
| Development502 SHA256 | `45f91e320482dde4d0724cdf42a341649d52e33aeae326f059c714edc97cc706` |

Presence artifact checksums: efficient
`10092bb5ac97320a1fb741d636c7b3ccf922035061e143435864109300570e94`;
balanced `e9d66b20a0dcc40548fe15a40177a2581cb0d38f9e34d7e57bd82a69df957a1d`;
quality `e8f718a436dbbe90850d4824cfff63113226f145ee633fd230a7b386347bc553`.
All are `v1.0.0`. Stored thresholds are respectively
`0.3611212567614537`, `0.4024789523609449`, `0.342865870443245`.

The support fixture SHA256 is
`d6c7d5d87235cd6b0f9d24eac43b30c3ace9f0bf4f421ef5d5d812de79827a17`;
rubric `30ce98dbac3de4943839123d9e8de41c6c5190124399c6e5821cfe5f391e6d56`;
execution review receipt `ed2984781bf375bfc080a9d406f29a9bbd2b3aaa1b61f6afe347dd502521fb42`.
The receipt's tracked raw bytes have a different CRLF hash; the support
`execution-copy-provenance.json` records that normalization. Its SHA256 is
`23123082d6a440c15e6588439e5a0efbd29697a2f9ad66bb8d19f8d7d3a7dbb6`.
Fixture and rubric hashes match the reviewed receipt. Labels remain assistant
provisional and professor-pending: 24 controls, 17 disclosure candidates,
7 ambiguous exclusions, 12 families, 4 explicit visibility hints.

The proposed `evaluation/results/contextual_cascade_20261004_v1` did not exist at
this checkpoint. Never overwrite a failed or completed study directory.

## Source map and existing guards

- `evaluation/evaluate-contextual-cascade.py::bind_inputs` loads the strict
  all-profile fit and both allowed semantic artifacts, binding bytes, float32
  fingerprints, sources, target, caller SHA, and supplied actual Image IDs.
- `run_stage` collects ordinary/gate-zero/regex+NER triplets; `verify_live` and
  `verify_triplet` check raw semantic parity, unchanged regex/NER findings,
  gate decisions and both identities, including contextual clean outputs.
- `calibrate` considers 0/1, probabilities, and their next larger double;
  chooses maximum full-pipeline specificity with recall >=.90, then higher
  recall/threshold. All six complete collections precede one exclusive selection.
- Every selected validation endpoint is measured live and must match its actual
  API-outcome projection. All six must have parity proofs or ineligible skips
  before any development request. Input IDs/truth/groups, raw RPC hashes, metrics,
  selection proof, and unchanged fit/control bindings are rechecked.
- `RuntimeClient` imports **`privoke.v1`** from the generated directory. This
  matches `evaluation/Dockerfile`'s protoc output and the existing gRPC bridge;
  do not rename it to a different generated namespace.
- `services/model-streaming-service/cmd/server/catalog.go::load` reloads the
  existing catalog path per request. An existing `privoke-balanced` checkpoint
  swap does not require rebuilding the model server. Runtime snapshot refresh
  still requires identity probes through its configured cache TTL.
- `evaluate-contextual-regressions.py::frozen_study` independently verifies all
  six calibration/live-validation proofs against the pinned validation file.
  It takes the selected threshold from the frozen choice and applies only the
  four explicit fixture visibility hints to both ordinary and gated requests.

Root's saved `evaluation/contextual-cascade-tests-preflight-v1.log` records
13 cascade unit tests passing in 5.777 seconds. I read that evidence; I did not
invoke Docker. These tests do not prove live catalog identities or namespace
availability in the selected evaluator image.

## Required root preflight

1. Freeze the executing Git SHA after controller integration; preserve the same
   caller bytes, support copies, four-file Compose model and full Image IDs for
   every phase. Inspect actual container `.Image`, not a mutable tag. The supplied
   `a7ac...`/`7f895...` abbreviations are not accepted CLI values.
2. Use the same four Compose files in order below; root runs `config --services`
   and `ps` to verify the existing project and healthy runtime/model/updater.
   No serving-image rebuild during the matched study. No fuzzer/update requests;
   all startup training must remain zero and no external writer may run.
3. In the evaluator image, import generated `privoke.v1.runtime_pb2` and assert
   request field 10, `SemanticPresenceGate.threshold` presence, and trace fields
   including both identities. Run the strict fit guard inside Linux on the exact
   fit path; validate support protocol/fixture/rubric/review hashes there.
4. Archive exact prior bytes for contextual balanced and the three original
   presence bases before any write. Validate them against the fixed selected
   prior/control/fit identities. Root currently reports these bases restored;
   this audit did not read the running volume or independently verify that claim.
5. Probe explicit baseline presence identities and an innocuous gated request
   with threshold zero. Require APPLIED trace plus matching contextual/presence
   version/checksum/fingerprint; reject an older server ignoring the request.
   After each checkpoint switch/restoration, repeat bounded identity readiness
   polling; never infer cache readiness from version alone or a fixed delay.
6. No final path or final example read is needed. Calibration accesses validation
   only. Development data are opened by the caller only after all-six parity.

## Exact caller phase commands and ordering

Run from the repository root. Root supplies full actual Image IDs and the final
execution SHA as `$RuntimeImageId`, `$EvaluatorImageId`, `$ExecutionSha`.
These are command templates for the controller; its checked contextual install
and restoration surround each control group. They are not permission to run
measurements before the preflight/restoration contract is in place.

```powershell
$ComposeFiles = @('-f','docker-compose.yml','-f','evaluation/compose.tests.yml','-f','evaluation/compose.public-negatives.yml','-f','evaluation/compose.presence.yml')
$Support = '/workspace/evaluation/results/contextual_cascade_20261004_support'
$Study = '/workspace/evaluation/results/contextual_cascade_20261004_v1'
$Validation = '/workspace/evaluation/results/representation_20261004_v3/prepared/validation.jsonl'
$Development = '/workspace/evaluation/results/representation_20261004_v3/prepared/development.jsonl'
$Common = @('--study-root',$Study,'--fit-root','/workspace/evaluation/results/presence_profiles_20261004_v1','--original-artifact',"$Support/original.json",'--current-artifact',"$Support/selected-prior.json",'--validation-file',$Validation,'--development-file',$Development,'--source-revision',$ExecutionSha,'--fit-source-revision','d52bf84d83addb827cc21b96f0be8ecc995bfaaa','--protocol-file',"$Support/protocol.md",'--protocol-sha256','2030fd53264bd5000775c1ddfbfd1e7dccc7267f395f89e66410b76e057ce720','--runtime-image-id',$RuntimeImageId,'--evaluator-image-id',$EvaluatorImageId,'--target','client-runtime:50054')
```

For each phase in this order: `collect-validation`, `evaluate-validation`,
`evaluate-development`, run original efficient/balanced/quality, then current
efficient/balanced/quality. Install/probe only that semantic checkpoint before
its group; retain all three original presence bases. Restore/probe the prior
semantic artifact after each control group, even on failure. Each pair command:

```powershell
docker compose @ComposeFiles run --rm --no-deps -T evaluation-tests python /workspace/evaluation/evaluate-contextual-cascade.py @Common --phase $Phase --control $Control --profile $Profile
```

**After all six collect-validation reports, before any evaluate-validation:**

```powershell
docker compose @ComposeFiles run --rm --no-deps -T evaluation-tests python /workspace/evaluation/evaluate-contextual-cascade.py @Common --phase calibrate
```

Do not put calibration inside either control/profile loop. Execute all six
evaluate-validation commands even for ineligible choices so the explicit skip
records exist. All-six validation completeness is a hard barrier before dev.
Execute all six fixed development commands without reselecting thresholds.

After the all-six parity barrier (recommended after fixed development endpoints),
run all six frozen fixture comparisons with the matching semantic checkpoint:

```powershell
docker compose @ComposeFiles run --rm --no-deps -T evaluation-tests python /workspace/evaluation/evaluate-contextual-regressions.py --study-root $Study --validation-file $Validation --case-file "$Support/fixture.jsonl" --rubric-file "$Support/rubric.md" --fixture-review-file "$Support/fixture-review.json" --output-dir "$Study/contextual-regressions/$Control-$Profile" --control $Control --profile $Profile --source-revision $ExecutionSha --runtime-image-id $RuntimeImageId --evaluator-image-id $EvaluatorImageId --target client-runtime:50054
```

Maximum planned RPC count if all six pairs are eligible: 17,424 collection calls,
11,616 live-validation calls, 6,024 development calls and 576 fixture calls.
Ineligible endpoints skip calls. Readiness probes and control-call overhead must
be recorded separately from cascade request latency.

## Proposed controller boundary and checks

Own only new `evaluation/run-contextual-cascade-study.py` and
`evaluation/tests/test_contextual_cascade_runner.py`. Do not weaken the external
study controller's global artifact allowlist. Add a controller-local contextual
allowlist of the two fixed balanced checksums above, and an exact prior-byte
restore path that validates architecture/model ID/checksum/fingerprint before
write and after publication. Presence identities stay pinned to the original fit.

Use generated RPC clients only for scoring; reuse bounded subprocess/admin
archive primitives without importing detector implementation. Keep all input JSON
off shell interpolation. Named detached jobs permit durable status/log capture
and bounded polling. A timed-out mutation or scoring job must be quiesced/proven
finished before restoration; unknown publication must never be overwritten.
Archive all actual IDs/image/source/control transitions and attempts, preserve
failures, and prove final equality of the four prior artifact byte hashes.

Controller tests should cover order/all-six barriers, no early dev RPC, ineligible
skip handling, rejected identities and protocol/image/source changes, original
versus current allowlist restrictions, cache-probe failure, exclusive output,
named job failure/timeout, successful exact restoration, failed restoration
remaining visible, and unknown mutation blocking restoration. Root runs focused
Docker tests and one preflight before authorizing its own live execution.

Original controls are primary exploratory comparisons. Current controls have
documented validation-curriculum overlap and are diagnostics. Binary annotation
proxy improvements cannot establish contextual privacy truth. Report losses,
actions, source counts and the provisional fixture disagreements; professor and
independent-human contextual review remain pending. Neither this audit nor the
fixed experiment promotes a default or establishes the completion target.
