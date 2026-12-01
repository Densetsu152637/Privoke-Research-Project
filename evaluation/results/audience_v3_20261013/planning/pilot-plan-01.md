# AU3-PILOT-PLAN-01

Status: ready for root review; plan only. No servers, builds, copies, model preparation, fitting, inference, Git or tracked-source writes were performed for this milestone. Owner /root; planner /root/au3_audience. Date2026-10-13. Root accepted the direction in principle; execution still requires the source/pilot GO after trainer handoff and root review of this exact plan.

The pilots prove actual automatic AU3 source consumption and bounded physical training/publication mechanics. They are separate from the three AU3 study fits and never consume FRESH. A successful pilot is not model-quality evidence or a production promotion. Preserve all unsuccessful attempts and unknown outcomes.

## Current observations and gates

- Host Go is unavailable (`go version`: executable not found). Docker Compose5.5.1 is available. Therefore use Docker only for the normal Go model-streaming server; Python runtime, fuzzer, updater, client loops, scoring-free audits and both v3 fits run on the host.
- Read-only listener inventory found no listeners on53551/53552/53553/53554 or53671/53672/53673. Recheck immediately before launch; never stop an existing owner to obtain a port.
- Normal source candidate `models/privoke-balanced.json`: SHA256 `dcacb490bf19cf771fe4084e7f3484d83daee040609c496c1aef04f0da779b51`, IDprivoke-balanced, v0.3.0, Tiny hidden32/layers2/heads4/max_tokens96, no existing receipt marker. It is NOT an EN3 v3 model. Copy it unchanged outside the mutable catalog, then prepare a distinct full-capability copy with max_tokens96 (no extra positional rows). Every original parameter value must remain equal at preparation; flags/metadata/version/checksum may change under the documented preparation API.
- V3 `CheckpointStore.bootstrap` requires `scope=original`. Do not relabel EN3-selected manifests, bypass evidence admission, or seed them as ORIGINAL. Use independently copied efficient linguistic ORIGINAL assets at `models/experiments/pretrained_v3_20261012/initials/efficient`, manifest `a60ab3c01592dd3d759950f35fad1a291aa94e57c954cf6beffa4e97d66a686e`. This proves AU3 source integration in existing v3 HEADS/FULL network routes, not EN3 continuation through that route. EN3 continuation is covered separately by the AU3 host controller's all-tier probes/fits/native checks.
- The existing v3 study controller hardcodes BC01 schedule, old cells and ports. DO NOT invoke its init/bind/cycle commands for AU3, or rewrite frozen records. Use the actual v3 server APIs with an AU3-specific host dispatch/evidence helper.
- All server/data/source bytes must be stable for the pilot. Retain final source inventories, runtime environment, source commit AND dirty-working closure, runtime AU3 manifest, generated protobuf identities and pilot configuration BEFORE fit reservation. Compare host common.source_identity against all three v3 Health capabilities. Normal fingerprint binds audience.implementation_closure (ten files) plus runtime release SHA. Source drift stops before another physical fit.
- Runtime release currently shipped pin `7f17f43473deb4235ed189508008576abd19cf5eba0e9912d4c4ba4c58d7c010`. Fitting release is `evaluation/results/audience_v3_20261013/data/release-07/manifest.json`, SHA `41cfd9e476f3d0a17c2a4997efab2afbb6b044c5fbd55217b0614525a2571fe0`. Verify current accepted pins; trainer may finalize additional source files without altering row payloads. Pilot gates use the accepted final source closure, not these notes as an approval.
- Host executable `evaluation/.venv-v3-study/Scripts/python.exe` is the admitted Torch2.11 CPU environment for the existing native/server paths. Preflight actual package versions, Torch CPU autograd, deterministic=true and actual threads4. Do not silently switch to Torch2.12 for v3 server preflight.
- Run `evaluation/setup-host.py` only if generated clients are stale/missing and with root-authorized environment; it writes generated clients, so regeneration must precede final closure freeze. No dependency installation is needed/authorized by this plan.

Root gates: source/data/pilot configuration and execution must identify exact artifacts and hashes. Root supplied the trainer admission contract during planning: root creates `--admission` JSON only AFTER independent review of actual pilot proofs:

```json
{"status":"accepted","study_id":"audience_v3_20261013","dataset_manifest_sha256":"41cfd9e476f3d0a17c2a4997efab2afbb6b044c5fbd55217b0614525a2571fe0","source_closure":"digest(canonical(audience_v3.sources(repo))) after final source fixes","evidence_files":{"data_review":{"path":"absolute planning/data-code-admission-01.json","sha256":"38c3c3603b68f87727e1a1f68bc84d7666de4295cb4bf2be1ed71bbe00e28eb8"},"normal_pilot":{"path":"absolute actual HEADS/FULL proof","sha256":"actual hash"},"v3_pilot":{"path":"absolute actual candidate proof","sha256":"actual hash"}}}
```

The descriptive strings above are placeholders in this PLAN, never an accepted gate file. Pilots report evidence; they cannot self-accept. Root computes the exact final source closure and real absolute proof paths/hashes and reviews them before creating the accepted gate. All stages recheck those pins. No FRESH-opening gate applies because pilots never open that payload.

## Paths and lifetime

Use fresh exclusive roots, refusing any nonempty prior attempt:

- `models/experiments/audience_v3_20261013/pilots/normal-01/`: immutable initial copy, mutable catalog, updater receipts/journal, fuzzer evidence and server logs.
- `models/experiments/audience_v3_20261013/pilots/v3-heads-01/` and `v3-full-01/`: separate ORIGINAL copies, checkpoint stores, runtime fit DBs, fuzzer cycle DBs, policy and raw source/requests/responses/candidates.
- `evaluation/results/audience_v3_20261013/pilots/`: immutable protocol/gates, preparation/provenance inventory, process identities, host clients and final audit reports. Retain helper source hashes as pilot evidence.

Everything is under ignored experiment/result roots. No existing weights/catalogs/journals are mounted writable. Pilot candidates are retained; do not remove them as temporary scratch. Clean up owned processes/container only after terminal evidence/replay, and retain stores/copies for audit.

## Commands and launch mechanics after GO

All snippets below run from `D:/Git Repositories/Privoke-Research-Project`. `$taskRepo`, `$taskPy`, `$taskNormal` etc. are task-specific variables; do not repurpose HOME/CODEX_HOME. Commands in this plan have NOT been executed.

```powershell
$taskRepo = (Get-Location).Path
$taskPy = Join-Path $taskRepo 'evaluation/.venv-v3-study/Scripts/python.exe'
$taskPilotRoot = Join-Path $taskRepo 'models/experiments/audience_v3_20261013/pilots'
$taskNormal = Join-Path $taskPilotRoot 'normal-01'
$taskV3Heads = Join-Path $taskPilotRoot 'v3-heads-01'
$taskV3Full = Join-Path $taskPilotRoot 'v3-full-01'
$taskResults = Join-Path $taskRepo 'evaluation/results/audience_v3_20261013/pilots'
```

An authorized preparation helper creates exclusive directories, copies bytes with retain-if-identical semantics, records SHA inventories, prepares the normal artifact and writes the two canonical v3 policies. This is new pilot evidence tooling, not an existing tracked CLI. Keep it under the assigned pilot result root, with its exact source retained and audited before execution. Equivalent existing normal preparation command after creating `normal-01/catalog`:

```powershell
$taskSourceRevision = (git rev-parse HEAD).Trim()
$taskGeneratedAt = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
& $taskPy evaluation/prepare-underlying-training-model.py `
  --input "$taskNormal/initials/privoke-balanced.json" `
  --output "$taskNormal/catalog/privoke-balanced.json" `
  --version au3-normal-pilot-01 `
  --generated-at-unix $taskGeneratedAt `
  --source-revision $taskSourceRevision --max-tokens 96
```

Before this command, copy `models/privoke-balanced.json` unchanged to `normal-01/initials/privoke-balanced.json` and verify the pinned SHA; use that retained copy as `--input` in the final helper/command. The source revision is ancestry plus an independently frozen working-source closure, never a claim that HEAD alone contains dirty prerequisites.

For normal model streaming, create an ignored Compose override at `normal-01/model-only.compose.yml` containing exactly:

```yaml
services:
  model-streaming-service:
    image: privoke-au3-normal-model:pilot-01
    ports: !override ['127.0.0.1:53551:50051']
```

Compose5.5.1 supports the replacement-port override. Use the maintained standalone normal server definition, but a unique project/image and fresh isolated catalog. The model-only override must not start its legacy fuzzer/updater/runtime services or their eight-row fixture.

```powershell
$env:FT5_STATE_DIR = $taskNormal
$taskCompose = @('-p','privoke-au3-normal-20261013',
  '-f','evaluation/compose.underlying-training-smoke.yml',
  '-f',"$taskNormal/model-only.compose.yml")
docker compose @taskCompose config --services
docker compose @taskCompose ps --all
docker compose @taskCompose build model-streaming-service
docker compose @taskCompose up -d --no-deps model-streaming-service
docker compose @taskCompose ps
```

Retain exact image ID, build log, sanitized resolved service/mount/port settings and container identity. Do not overwrite the FT5 historical image tag. Health can use the model container's existing `/model-streaming-service healthcheck` server probe, or host ModelStreamingService RPC; no Python tests run inside Docker. Mount source must resolve to the checked private `normal-01/catalog` directory.

Host Python processes use `Start-Process -WindowStyle Hidden`, explicit cwd and redirected separate stdout/stderr files. Set each process's environment temporarily and restore the shell's previous values immediately after launch. `-ArgumentList @('-u', ('"' + $scriptPath + '"'))` is sufficient for the known script path; do not interpolate shell-built Python code. The venv launcher PID may differ from the Python process owning the port: retain the actual port-owner PID and command line after readiness, not only Start-Process.Id.

Common normal host environment:

```text
PYTHONPATH=<repo>/shared/python;<repo>/extension/client-runtime/generated;<repo>/extension/client-runtime;<repo>/models
MODEL_ID=privoke-balanced
PRIVOKE_MODEL_DEVICE=cpu
OMP_NUM_THREADS=4
MKL_NUM_THREADS=4
TELEMETRY_ENABLED=false
TEMP=<normal-01>/tmp
TMP=<normal-01>/tmp
```

Normal runtime environment additionally:

```text
PRIVOKE_STACK_MODE=internal
PRIVOKE_LLM_CHOICE=streamed
MODEL_STREAMING_TARGET=127.0.0.1:53551
MODEL_STREAMING_CACHE_TTL_SECONDS=1
```

Write a bounded `runtime-host.py` helper in the ignored pilot root, hash it before launch, using the same factory as the maintained FT5 server:

```python
import json, os
from pathlib import Path
import torch
from src.hosting.grpc_server import create_grpc_server

torch.set_num_threads(4)
torch.use_deterministic_algorithms(True)
server = create_grpc_server(telemetry_reporter=None)
assert server.add_insecure_port('127.0.0.1:53554')
server.start()
Path(os.environ['AU3_READY_RECORD']).write_text(json.dumps({
    'pid': os.getpid(), 'threads': torch.get_num_threads(),
    'deterministic': torch.are_deterministic_algorithms_enabled(),
    'torch': torch.__version__, 'port': 53554}) + '\n')
server.wait_for_termination()
```

Launch it with `$taskPy -u <runtime-host.py>` in a hidden process. Do not launch the product main/pipeline constructor. Health using existing host client:

```powershell
& $taskPy shared/python/grpc_healthcheck.py client-runtime 127.0.0.1:53554 extension/client-runtime/generated --timeout 3
```

Normal fuzzer process additionally:

```text
FUZZER_PORT=53553
FUZZER_ID=au3-normal-pilot-fuzzer
PARAM_UPDATE_TARGET=127.0.0.1:53552
PRIVOKE_RUNTIME_TARGET=127.0.0.1:53554
PRIVOKE_FUZZER_DUMP_DIR=<normal-01>/fuzzer
FUZZ_MAX_PROMPT_COUNT=256
FUZZ_HELDOUT_PROMPT_COUNT=16
FUZZ_TRAINING_TRANSFORMS_PER_EXAMPLE=1
FUZZ_TRAINING_LEARNING_RATE=0.003
FUZZ_TRAINING_MAX_GRADIENT=0.00001
FUZZ_MIN_EXACT_MATCH_RATE=0
FUZZ_TIMEOUT_SECONDS=180
```

These small-step settings reuse the documented mechanics-pilot lane; they are not the AU3 study optimizer. Do not change them after observing outcomes without a new prospective pilot record/root decision. Remove ambient `FUZZ_CONTEXTUAL_SAMPLING_STRATEGY`, prompt/curriculum paths, AU3 custom pins and legacy prepared-policy paths from this PRIVATE process environment. Absence must select the shipped AU3 source; do not set a manual audience strategy or inject cases.

```powershell
# Hidden Start-Process, with the environment above and explicit logfile paths:
& $taskPy -u services/privoke-fuzzer/src/main.py
& $taskPy shared/python/grpc_healthcheck.py privoke-fuzzer 127.0.0.1:53553 extension/client-runtime/generated --timeout 3
```

Normal updater process additionally:

```text
PARAM_UPDATE_PORT=53552
PARAM_UPDATE_SOURCE_ID=au3-normal-pilot-auto
PARAM_UPDATE_STORAGE_PATH=<normal-01>/updates/updates.jsonl
MODEL_ARTIFACT_PATH=<normal-01>/catalog/privoke-balanced.json
PARAM_UPDATE_MAX_ABS_GRADIENT=1.0
FUZZER_TARGET=127.0.0.1:53553
FUZZER_PROMPT_COUNT=32
FUZZER_TRAIN_UNDERLYING=true
FUZZER_CYCLE_STATE_PATH=<normal-01>/updates/training-cycles.sqlite3
FUZZER_REQUEST_INTERVAL_SECONDS=0
FUZZER_REQUEST_INITIAL_DELAY_SECONDS=2
FUZZER_REQUEST_TIMEOUT_SECONDS=180
FUZZER_REQUEST_MAX_ATTEMPTS=1
FUZZER_REQUEST_SEED=42
```

```powershell
# Launch LAST, after other three services are application-ready:
& $taskPy -u services/param-update-service/app/server.py
& $taskPy shared/python/grpc_healthcheck.py param-update-service 127.0.0.1:53552 extension/client-runtime/generated --timeout 3
```

`serve()` starts the actual updater requester thread. Interval0 causes `request_fuzzer_loop` to return after its one cycle; it is not an infinite busy loop. The updater RPC server remains alive for replay/status queries. A completed same-config one-shot journal also stays complete on restart. Do not restart for a replacement cycle or alter its seed; controlled replay uses exact saved request bytes below.

## Normal acceptance client and assertions

Use a host-only pilot audit helper under the ignored result root; it may poll read-only journal snapshots in bounded intervals (at most30seconds per tool wait/update), but it does not choose labels/examples or dispatch the first cycle. Retain all snapshots, final journal row, logs, raw request/response protobufs and full fuzzer training evidence. Required results:

1. Exactly one updater cycle exists, with `heads` then `full_encoder`; both accepted for the full normal publication gate. Each journal stage retains its automatically built FuzzerTrainingRequest bytes. Its metadata has `initiator=param-update-service`, no manual contextual_sampling_strategy and no supplied cases. Count32/seed42/model identity match the protocol.
2. Fuzzer source resolution is audience_coverage_v1 before reservation/replay, with the accepted runtime-release and ten-file implementation pins. Actual source audit has24AU3+8unchangedPH3, six audiences each four new rows, 2actual+1hard-clean+1mild-source each, ten primary categories and4sensitive+4clean rehearsal per32. Full source IDs/provenance are durable, compact digests/counts are the RPC metadata. No FRESH source/path is reachable.
3. Decode retained `ComputeSemanticGradientsRequest` and full-scope counterpart from execution_evidence. Explicit layers exactly[4]; actual executions exactly training64, base_heldout16, candidate_heldout16, all sole layer4/statusok. Verify every actual train wire against source originals and maintained seeded invariant transform (named+packed target/weight). Guards carry the existing packed-target wire contract and match exact declared validation rows. No extra layer/presence/product execution is admissible.
4. HEADS has only six head tensors; FULL has the complete declared full-Tiny trainable inventory. Gradients are finite, within cap and response identity/base matches the exact streamed artifact. Record nonzero tensor changes/fingerprints rather than claiming a version increment proves learning. The guard is a mechanics safety check; do not report it as held-out model quality.
5. Two real updater receipts and the streaming mutable-artifact versions show head S0→S1, then full baseS1→S2. The full request's expected_base_version equals the acknowledged head applied version. Audit actual update payload/receipt/checksum and private catalog binding, not only fuzzer responses. Shared production catalogs remain unchanged.
6. Same-ID replay: reconstruct the ORIGINAL unscoped FuzzerTrainingRequest from each journal `request_protobuf_hex`. Call FuzzerServiceStub.RunTrainingCycle for heads and RunUnderlyingTrainingCycle for full with those exact bytes; full service applies its source namespace once internally. Expect accepted=true, matching original model/base/applied versions/count32, and metadata replayed=true. Normal replay response bytes need not match the richer original response. Snapshot journal/receipt/fuzzer physical-evidence counts and catalog SHA before/after: they must be unchanged. Replaying a fresh ID is not this test.
7. Unknown transport outcomes are preserved and reconciled using existing receipt/status APIs; never automatically redispatch a possibly completed fit. A definite guard rejection is retained as a rejection and blocks the full normal accepted-receipt gate. Do not weaken the guard, replace a hard case, use zeroed fabricated deltas or tune on FRESH to force a green pilot. Root decides the bounded next action from retained evidence.

Core replay call (inside the retained host helper, after reading one finalized journal row):

```python
from privoke.v1 import parameters_pb2 as p, parameters_pb2_grpc as r
import grpc
with grpc.insecure_channel('127.0.0.1:53553') as c:
    stub = r.FuzzerServiceStub(c)
    for stage, method in [('heads', stub.RunTrainingCycle),
                          ('full_encoder', stub.RunUnderlyingTrainingCycle)]:
        request = p.FuzzerTrainingRequest.FromString(bytes.fromhex(cycle['stages'][stage]['request_protobuf_hex']))
        replay = method(request, timeout=180)
        assert replay.accepted and replay.metadata.get('replayed') == 'true'
        assert replay.applied_version == cycle['stages'][stage]['applied_version']
```

## V3 network pilots: two separate efficient ORIGINAL cells

Run serially on53673(checkpoint),53671(runtime),53672(fuzzer); each cell has its own immutable ORIGINAL copies/private stores. Stop the first cell's owned processes before using the same ports for the second. Both copies pin original efficient manifest/blob/config/vocab; no CURRENT EN3 files are overwritten or mounted writable.

Write canonical policy `dict(POLICY, steps=2, window_batches=1, epochs=2)` using common.canonical; validate_policy(...,pilot=True) before launch. All other policy fields remain the frozen existing v3 contract (AdamW headLR.001/encoderLR.00002, micro4, batch64, guard16, dropoutfalse). This is two steps, not two epochs of the AU3 study. Same seed42 and common AU3 TRAIN/guard source across both scopes.

Each private host process receives the common PYTHONPATH plus CPU/thread/temp settings. Exact process-specific environment/entrypoints:

```text
checkpoint:
  V3_STORE=<cell>/checkpoint
  V3_INITIAL=<cell>/original
  V3_BIND=127.0.0.1
  V3_PORT=53673
  python -u services/pretrained-v3/src/checkpoint_server.py

runtime (after checkpoint Health ready):
  V3_RUNTIME_STATE=<cell>/runtime
  V3_CHECKPOINT_TARGET=127.0.0.1:53673
  V3_DEVICE=cpu
  V3_TORCH_THREADS=4
  V3_BIND=127.0.0.1
  V3_PORT=53671
  python -u services/pretrained-v3/src/runtime_server.py

fuzzer (after runtime Health ready):
  V3_FUZZER_STATE=<cell>/fuzzer
  V3_RUNTIME_TARGET=127.0.0.1:53671
  V3_CHECKPOINT_TARGET=127.0.0.1:53673
  V3_POLICY_FILE=<cell>/policy.json
  V3_SAMPLING_STRATEGY=audience_common_frozen_stream_v1
  V3_BIND=127.0.0.1
  V3_PORT=53672
  python -u services/pretrained-v3/src/fuzzer_server.py
```

No custom AU3 manifest variables are needed: all three admitting processes use the pinned shipped runtime release. Remove ambient custom variables or provide the same explicitly trusted path+pin everywhere, never a request-controlled dataset path. Health must return checkpoint/runtime/fuzzer roles, readytrue, same final common.source_identity, and fuzzer sampler/policy SHA equal the frozen protocol. Record runtime actual Torch2.11 CPU4/deterministic, port-owner PIDs and every helper/source hash.

Exact host dispatch uses the actual shared AU3 schedule and network fuzzer service (not an offline fit):

```python
from pathlib import Path
from common import pb, rpc, parameters_pb2, channel, canonical, digest, source_identity
from fuzzer_training import schedule, validate_source_evidence
from privoke_model.v3_contract import POLICY, validate_policy, validate_execution, parse

policy = dict(POLICY, steps=2, window_batches=1, epochs=2)
validate_policy(policy, pilot=True)
train, guard, source = schedule(42, policy, sampler='audience_common_frozen_stream_v1')
assert len(train) == 64 and len(guard) == 16
# Retain canonical policy/source and exact wires EXCLUSIVELY before the request.
with channel('127.0.0.1:53673') as c:
    base = rpc.CheckpointServiceStub(c).ResolveCurrent(pb.Model(model_id='privoke-v3-efficient'), timeout=15).sha256
request = parameters_pb2.FuzzerTrainingRequest(
    request_id='au3-pilot-efficient-' + scope + '-01',
    source_id='au3-host-network-pilot', model_id='privoke-v3-efficient',
    seed=42, prompt_count=32,
    metadata={'expected_base': base, 'policy_sha256': digest(canonical(policy)),
              'source_commitment': digest(canonical(source))})
# scope is exactly 'heads' in v3-heads-01, 'full_encoder' in v3-full-01.
with channel('127.0.0.1:53672') as c:
    stub = rpc.V3FuzzerServiceStub(c)
    method = stub.RunTrainingCycle if scope == 'heads' else stub.RunUnderlyingTrainingCycle
    response = method(request, timeout=600)
```

The retained helper must write request/source/expected base before the call, record uncertain outcomes without replacement, and query GetFitStatus/GetCommitStatus if transport fails. The snippet omits only ordinary exclusive evidence I/O, not any source selection or fit decision.

V3 gates:

- `FitRequest.layers=[4]`, actual execution evidence `layers=[4]` (as enforced by validate_execution), scope correct,64TRAIN/16guard, optimizer_steps2 and source/train/guard commitments equal independently reconstructed AU3 wires/sidecars. Persist runtime execution JSON and request/response bytes.
- `validate_source_evidence` and native manifest/tensor validation pass on the ACTUAL staged candidate fetched from the private checkpoint service. Validate candidate parent/model/config/vocab/ORIGINAL pins and serialized_guard_parity=true. HEADS leaves encoder+pooler tensors unchanged; FULL physical training covers encoder/pooler/heads according to actual evidence and changed tensor inventory. Do not claim each first-step encoder gradient is nonzero for zero-initialized heads; inspect the complete two-step execution/change proof.
- Fit DB has one completed physical fit; fuzzer DB has one completed response; checkpoint receipt is terminal applied OR rejected. An admitted retained candidate plus a guard-rejected receipt establishes physical fit/source mechanics but not publication success. Report that distinction. Root's normal pilot still requires real accepted head/full updater receipts for its stronger publication gate.
- Same-ID exact replay to the same v3 fuzzer endpoint returns byte-identical cached response; fit row count, candidate manifest/blob, catalog state and receipt count unchanged. It must not dispatch another FitCandidate. Unlike normal replay, v3 cached metadata has no added replayed flag.
- A physical candidate/receipt is retained even if the publication guard rejects. Unknown fit/commit states stop for reconciliation; no same-ID refit, fresh ID replacement or arbitrary base-catalog edit.

Both efficient scopes are the minimum adequate v3 source integration coverage: same shared AU3 sampler/serialization/admission stack, distinct HEADS and FULL physical routes. Additional balanced/quality network pilots are not necessary to repeat that source-boundary proof; their actual AU3 study probes/fits/native exports remain separately required. This minimum does not claim all-tier network fitting or EN3 network continuation.

## Cleanup and handoff

After terminal replay/evidence, record final private model/catalog/receipt/source hashes and verify all original source paths are unchanged. Stop only the exact Python port-owner PIDs verified as belonging to this pilot. Stop/remove only the unique normal model-streamer Compose project/service, without `-v`, global prune, unrelated image/tag removal or any existing project action. Retain the new image identity/build provenance and all pilot model/evidence roots. Do not delete candidate weights or failed attempts.

Root receives separate normal and v3 acceptance tables: passed/failed/unrun, exact actual semantic traces, source IDs/coverage, physical fits/gradients, accepted/rejected receipts, catalog CAS versions, replay counts, source closures, immutable paths and limitations. No score from these16guards is substituted into the fresh six-model comparison.

## Concrete prerequisites still outstanding

1. Root source/pilot GO and final gate-record schema after trainer source handoff/required pre-existing dependency integration.
2. New bounded pilot preparation/admission/audit helper(s) under the assigned ignored evidence root, reviewed against this plan before model mutation. Existing server/requester paths are ready, but no AU3 network pilot CLI currently exists; do not pretend an unavailable command has run.
3. Build/readiness of one uniquely tagged normal Go streaming image; host Go absence is resolved by this server-only Docker lane, not an installation request.
4. Actual normal safety/publication and v3 guard outcomes are unknown until authorized execution. No source/API/package incompatibility was otherwise observed in this read-only planning pass.
