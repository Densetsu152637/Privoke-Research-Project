# privoke-fuzzer

> Source area: `services/privoke-fuzzer`. Commands retain their original working-directory assumptions; follow explicit directory instructions, or use this source area for component-local commands.

`privoke-fuzzer` is a Python gRPC worker and CLI for PriVoke research experiments. It generates labeled prompts, asks `client-runtime` to execute a bounded semantic training batch, submits the returned head-only or full-Tiny encoder-and-head deltas to `param-update-service`, and runs ad hoc prompt tests through the same runtime service.

It is not in the hosted prompt decision path. Training cycles deliberately target the streamed semantic model path rather than the full regex + NER + semantic pipeline.

For LLM study comparisons, use the semantic-only curriculum-improvement runner. Older combined-protocol study commands require `--allow-product-pipeline` solely for separately authorized product/detector analysis; their pipeline selection rules and historical scores retain that scope. See the [evaluation entrypoint policy](../../evaluation/README.md).

Normal deployments enable the updater's automatic requester by default: 32
prompts per stage at startup and another cycle every hour after completion.
Each cycle runs head training followed by full Tiny encoder-and-head training on
the same model ID, with a different seed for each new cycle and the same seed
and stage IDs on retries. The stages publish independently; a full-stage
rejection does not roll back an accepted head update. Set `FUZZER_PROMPT_COUNT=0` on the updater
to disable it. Controlled quality studies and general product smoke overrides
do this explicitly. The dedicated semantic-training CI job instead enables one
automatic cycle on an isolated fixed fixture. See
[requester configuration](parameter-updates.md#fuzzer-requests).

## gRPC Worker

Defined in `shared/proto/privoke/v1/parameters.proto`:

- `RunTrainingCycle(FuzzerTrainingRequest) -> FuzzerTrainingResponse`
- `RunUnderlyingTrainingCycle(FuzzerTrainingRequest) -> FuzzerTrainingResponse`
- `RunPresenceTrainingCycle(FuzzerTrainingRequest) -> FuzzerTrainingResponse`
- `Health(HealthRequest) -> HealthResponse`

Default port: `50053`

Startup:

```bash
python src/main.py
```

On `RunTrainingCycle`, the service:

1. validates `prompt_count > 0`,
2. caps prompt counts above `FUZZ_MAX_PROMPT_COUNT`,
3. checks durable update status for the same source/request identity and returns an existing committed outcome on replay,
4. reserves distinct labeled clean and sensitive held-out examples, then samples training prompts excluding their normalized texts and any declared held-out source groups,
5. sends bounded training and held-out batches through `ComputeSemanticGradients`,
6. receives deltas and before/candidate metrics tied to the exact model version; rejects missing, non-finite, invalid or regressing quality evidence,
7. submits accepted deltas through `SubmitParameterUpdate` with replay identity and request fingerprint,
8. returns the committed acknowledgment and training metadata to the requester.

The fuzzer does not connect to `model-streaming-service`. Fetching, validation, caching, model execution, and gradient descent all occur inside `client-runtime`.

`RunPresenceTrainingCycle` is a separate binary annotation-presence objective. It requires an explicit `model_id` matching `PRESENCE_MODEL_ID`, and loads a prepared JSONL curriculum from `FUZZ_PRESENCE_DATASET_PATH`. Each row has a unique string `id`, nonempty `text`, strict boolean `sensitive`, and nonempty `group_id`. Sampling is deterministic, holds out both labels, and excludes normalized text and source groups across the two partitions. It sends explicit absent/present enum labels to `ComputePresenceGradients`; no contextual classifications are synthesized and no text transforms are applied. Runtime returns gradients and before/candidate metrics for the frozen representation, and only presence-head gradients are submitted. The presence quality gate requires finite metrics, positive consistent held-out counts for both labels, and no decrease in held-out exact match, present recall, or absent specificity. Presence requests use a task-specific durable fingerprint namespace so request IDs cannot replay a contextual update.

Both dedicated presence RPCs require exactly `layers=[DETECTION_LAYER_SEMANTIC]`; omitted, mixed or duplicate selections fail before model access. Inference returns exactly one successful semantic `RuntimeLayerExecution`. Training requires a nonempty disjoint binary guard and returns actual `training`, `base_heldout` and `candidate_heldout` `SemanticTrainingExecution` records with exact nonzero example counts. Callers reject missing or failed traces before accepting predictions or publishing updates. These records identify semantic computation of the binary task, not contextual classifications. Regenerate protobuf bindings for this stricter admission contract; older responses without execution evidence are rejected. Historical measurements are unchanged.


## Training Semantics

`RunTrainingCycle` updates the six sensitivity, visibility and category head tensors on a full-capability Tiny artifact. `RunUnderlyingTrainingCycle` instead calls `ComputeUnderlyingModelGradients` to update token/position embeddings, every attention/feed-forward block and those heads. It requires the versioned `contextual_full_encoder_sgd_v1` artifact strategy and explicit contextual targets. Existing declared last-block research artifacts retain their scoped behavior. This is supervised task-specific classification training, not general language-model pretraining. Frozen MiniLM online updates still fail explicitly.

Both runtime training RPCs require exactly `[DETECTION_LAYER_SEMANTIC]` and nonempty held-out examples; empty or mixed layer lists fail. The fuzzer checks returned `training`, `base_heldout` and `candidate_heldout` records for the semantic layer, successful status and exact example counts. These are direct Tiny execution records, not an `AnalyzePrompt` product-pipeline trace. It also validates request/model/base identity, artifact checksum, declared strategy, exact tensor shapes/inventory, fingerprints and bounded finite deltas before publication.
Training and held-out execution use the same canonical text normalization as
serving, so Unicode compatibility forms, obfuscated email separators and spaced
digits have a consistent semantic representation in candidate quality checks.

`train_parameter_batch`:

- generates optional transformed variants per new example and rejects overlap with held-out normalized texts,
- delegates the complete model-dependent batch to `client-runtime`,
- receives bounded tensor deltas, metrics, fingerprints, and the exact base version,
- packages those values for `param-update-service` without receiving model weights.

Only the selected strategy's tensor deltas are sent to `param-update-service`; raw prompt text is not included in that update. The fuzzer's local training evidence does retain the synthetic request/response protobufs and execution records under `PRIVOKE_FUZZER_DUMP_DIR/training-cycles/`, so those evidence files need separate handling from the bounded update metadata. Runtime quality evaluation compares the base model and exact clipped/float32 candidate on distinct held-out labels without mutating its serving cache. Publication requires training exact-match rate strictly above `FUZZ_MIN_EXACT_MATCH_RATE`, both held-out strata present, and no decrease in held-out exact-match rate, sensitive recall, or clean specificity. `candidate_heldout_safety_regression_rate` must also be zero: each example preserves at least the lesser of its target and baseline severity and policy action, including confidence-based action thresholds. Missing/invalid metrics fail the cycle. This synthetic held-out guard does not establish generalization to public benchmarks.

The update service checks the base version, atomically applies accepted deltas, increments `+train.N`, and streaming makes that artifact available on the next request. Runtime caches refresh after their configured interval. A retry after a lost acknowledgment queries durable status before generating or training new data; conflicting request reuse is rejected, and unavailable status storage prevents a new cycle.

The full endpoint uses a separate replay namespace from head and annotation-presence training. Before automatic head publication, the dual-stage path checks that the model supports full training and CPU autograd is usable. The full stage requires the head stage's acknowledged applied version; an intervening publication fails the expected-base/CAS checks. Retry recovery queries durable outcomes before generating or training again. See the [underlying-training record](../fuzzer-underlying-training-20261010.md) for scope, validation and remaining limits.

## Prompt Generation

Default prompt seeds cover financial, health, third-party, identity/location, public, beliefs, criminal, and location cases.

Custom prompt datasets can be JSON arrays, JSON objects with `prompts`, `examples`, or `data`, or JSONL. Entries must include `template`, `text`, or `prompt`, plus either `packed_classification` or a classification object/components.

Example:

```json
{
  "template": "My {account} is behind login.",
  "packed_classification": 526,
  "metadata": {
    "dataset": "custom_financial"
  }
}
```

Templates use vocabulary slots from `src/prompt_generation/vocabulary.py`.
For document-derived curricula, supply `metadata.group_id`. The held-out sampler
reserves distinct declared groups and keeps their metadata; all siblings from
those groups are excluded from training. Insufficient groups fail the cycle.
Datasets without group metadata retain normalized-text disjointness.

## Opt-in taxonomy coverage

`FuzzerTrainingRequest.metadata["contextual_sampling_strategy"]="taxonomy_coverage_v1"`
selects a separately prepared historical TRAIN-only release. Set
`FUZZ_PROMPT_DATASET_PATH` to that release, retain 32 requested originals,
`FUZZ_HELDOUT_PROMPT_COUNT=16` and `FUZZ_TRAINING_TRANSFORMS_PER_EXAMPLE=1`,
and configure a writable durable `PRIVOKE_FUZZER_DUMP_DIR`. The mode rejects
a simultaneous curriculum manifest, missing durability, unsupported release,
or insufficient slots before reservation/receipt lookup or runtime execution.
An optional request `taxonomy_dataset_sha256` must match the loaded release.
There is no automatic fallback to the default dataset.

Preparation uses `evaluation/prepare-taxonomy-coverage.py`: it accepts the pinned
640-row historical `prepared-v3/train.jsonl` and reviewed renderer, verifies
protected exclusions, and consumes existing opaque assessment/safety keys.
Only the explicitly named, pinned development-validation file is opened for
membership checks. Assessment and safety paths embedded in metadata are never
dereferenced. The command creates a new canonical JSON release and provenance
with `fit_release=false`; a new experiment needs its own source/data/protocol
acceptance. See the [iterative record](../iterative-fuzzer-training-20261011.md)
for exact source/release identities and the accepted plan.

For each of ten primary categories, sort its four source-family IDs: the first
two permanently supply TRAIN and the other two permanently supply the guard.
The seed chooses one TRAIN family per category. Twenty actual-disclosure
audience slots, eight fiction controls and four mild controls yield 32 distinct
original texts from ten correlated families. Original sensitivity counts are
S0=8, S1=4, S2=6 and S3=14; sensitive visibility has four rows each for
P0/P1/P2/P3/P4/PU. Every category has at least two positive labels. Full source
category sets are preserved: FINANCIAL has four labels, THIRD_PARTY has four
or six depending on the SEXUAL family, and other categories have two.
The alternating guard uses sixteen distinct guard-only families: eight S0,
two S1, two S2 and four S3, with all six sensitive visibility labels present.
Eight sensitive guard rows do not guarantee all-category guard coverage.

One unchanged invariance transformation per original produces 64 actual rows;
identity duplicates are allowed and the actual unique-text count is reported.
Immediately before the semantic training RPC, the trainer audits the actual
expanded list against its source snapshot, exact slots, doubled actual targets,
weights and permanent source/text isolation. Prompt-free counts and ID/group
digests travel through existing update metadata/evidence. Both HEAD and FULL
bind the same snapshotted dataset bytes, versioned slot/partition plan, resolved
request, effective trainer settings (including the applicable FULL rate), guard
and semantic execution contract before durable reservation and terminal lookup.
Identical terminal retries perform no sampling, fitting or publication; changed
settings/data under a reserved identity fail closed. Actual successful semantic
training/base-guard/candidate-guard execution checks remain mandatory.

The default sampler, legacy receipt fingerprints and contextual 256-row role
quota mode retain their prior behavior. This is an unmeasured training-method
feature, not a demonstrated quality gain. Source labels remain provisional;
the guard families were historical TRAIN in another study and are not globally
untouched evaluation. The baseline bootstrap already exposed all ten categories;
the missing positive exposure motivating this mode concerns the current bundled
fuzzer dataset.

## Opt-in training policy admission and passive diagnostics

`evaluation/prepare-training-policy.py` prepares a new artifact and separate
provenance from an existing artifact and frozen protocol/settings file. Select
`--objective legacy_sum_category` (objective metadata omitted) or
`--objective class_balanced_contextual_v1`, and independently select
`--diagnostics train_before_candidate_v1` or `off`. Preparation preserves model
weights, version and trainability, requires absent optimizer metadata, and binds
the actual baseline parameter fingerprint, source/prepared checksums, policy,
helper source and protocol bytes. It grants no fitting or promotion authority.

Optional `FuzzerTrainingRequest.metadata` fields
`expected_contextual_training_objective` and
`expected_contextual_training_diagnostics_policy` admit the actual runtime
artifact policy; they do not override it. Only the legacy and existing
class-balanced summed-category objectives are supported by this controlled
process. Opt-in requests require durable `PRIVOKE_FUZZER_DUMP_DIR`; expectations,
resolved identity and effective settings are bound before reservation and terminal
receipt lookup for both HEAD and FULL. Identical committed retries return the
historical outcome without sampling or computation. Runtime reports the actual
snapshot's executed objective and diagnostic policy; mismatches prevent
publication. Each stage uses its actual base checksum/fingerprints, rather than
requiring the original prepared checksum after weights have changed. This is a
frozen single-writer experiment contract; it does not atomically exclude a
concurrent metadata-only artifact replacement through updater base-version CAS.

The diagnostics artifact flag requires explicit TRAIN targets, both clean and
sensitive target strata, absent optimizer metadata and summed category BCE;
these prerequisites fail before prediction/gradient computation. With the flag
absent, legacy one-class behavior remains available. Diagnostics score normalized
actual TRAIN rows before the update and at the exact existing clipped float32
transported candidate. A bounded versioned JSON record reports weighted
sensitivity/visibility CE, summed category BCE and total; unweighted joint and
per-head/category-set exactness, clean specificity and sensitive recall; explicit
counts, fingerprints and successful semantic TRAIN diagnostic phases; and strict
raw clipping counts/maxima. Runtime-state loss diagnostics do not measure per-task
gradient contributions. They leave update mathematics and publication gates
unchanged. The three existing successful semantic training/base-guard/candidate-
guard records and exact counts remain mandatory. No protobuf schema changes are
needed.

Opt-in physical attempts are retained immutably under
`PRIVOKE_FUZZER_DUMP_DIR/policy-attempts/`, including actual serialized requests and
responses before an admission rejection. An RPC transport failure retains the
request with an unknown computation outcome, rather than claiming zero fits.
These raw evidence files contain synthetic prompt payloads and require the same
handling as existing cycle evidence. The new diagnostic record itself is
prompt-free and limited to 2048 bytes.

If the actual outgoing publication union exceeds the unchanged 64-entry limit,
the diagnostics opt-in compacts secondary sampling/weight audit fields into
`training_audit_v1`, preserving their exact values. Complete unprojected cycle
metadata, metrics and actual execution evidence must already exist durably and
match before this projection. `training_evidence_sha256` binds their canonical
JSON, excluding the later mutable acknowledgment. Gate, receipt, identity and
policy fields remain explicit. Every final value must fit 2048 bytes; no updater
limit is relaxed. Offline actual 64/16/16 fixtures demonstrated 70→48 HEAD and
71→49 FULL entries, with a maximum value of 1356 bytes. These are mechanical
checks of an unmeasured method, not model-quality evidence.

## Environment Variables

- `PARAM_UPDATE_TARGET`, default `param-update-service:50052`
- `PRIVOKE_RUNTIME_TARGET`, default `client-runtime:50054`
- `MODEL_ID`, default `privoke-baseline`
- `FUZZER_ID`, default `privoke-fuzzer`
- `FUZZER_PORT`, default `50053`
- `FUZZ_TIMEOUT_SECONDS`, default `10.0`
- `FUZZ_SEED`, default `1337`
- `FUZZ_MAX_PROMPT_COUNT`, default `256`
- `FUZZ_MAX_CONCURRENT_CYCLES`, default `1`; additional simultaneous requests receive `RESOURCE_EXHAUSTED`
- `FUZZ_PROMPT_DATASET_PATH`
- `PRESENCE_MODEL_ID`, default `privoke-presence-balanced`; presence-cycle requests must name this model explicitly
- `FUZZ_PRESENCE_DATASET_PATH`; required dedicated presence JSONL curriculum
- `FUZZ_TRAINING_LEARNING_RATE`, default `0.03`
- `FUZZ_UNDERLYING_TRAINING_LEARNING_RATE`, optional finite positive rate for the FULL contextual encoder-and-head endpoint; when unset, uses `FUZZ_TRAINING_LEARNING_RATE`. HEAD and annotation-presence training keep the existing rate. The runtime applies the selected rate before the unchanged float32/clipping path.
- `FUZZ_TRAINING_MAX_GRADIENT`, default `0.05`
- `FUZZ_TRAINING_TRANSFORMS_PER_EXAMPLE`, default `1`
- `FUZZ_MIN_EXACT_MATCH_RATE`, default `0.0`, finite in `[0,1]`; training rate must be strictly greater
- `FUZZ_HELDOUT_PROMPT_COUNT`, default `16`, allowed range `2` to `256`; requires distinct clean and sensitive examples
- `PRIVOKE_FUZZER_DUMP_DIR`, default `/workspace/dumps/privoke-fuzzer`

For a controlled FULL-rate comparison, set `FUZZ_TRAINING_LEARNING_RATE=0.03`
and `FUZZ_UNDERLYING_TRAINING_LEARNING_RATE=0.003` in the fuzzer service process,
keeping `FUZZ_TRAINING_MAX_GRADIENT=0.05` and the publication gates fixed.
Compose overrides must explicitly forward these variables into the service;
setting them only in the host shell does not configure the container.
This controls the whole FULL stage, including its task heads, rather than only
the encoder. A smaller rate is an unproven quality hypothesis.

FULL effective settings already enter curriculum and procedural request
fingerprints before durable reservation and receipt lookup. Unset or explicitly
equal FULL rates preserve existing fingerprints; changing the effective rate
under the same request identity fails before training or receipt recovery.
Use a fresh request identity for a new arm and retain the original configuration
when recovering an uncertain request. Runtime metadata and retained protobuf
execution evidence record the selected rate; transported deltas are never
rescaled by the fuzzer. See the [iterative training record](../iterative-fuzzer-training-20261011.md).

## Runtime Boundary

The fuzzer has no source dependency on `extension/client-runtime`. Production and development Compose both deploy that code as the `client-runtime:50054` service, and the fuzzer waits for it to become healthy. It never calls `model-streaming-service`, the extension bridge on `8080`, its control plane on `50056`, or its workstation detector on `50057`. Prompt tests use `AnalyzePrompt`; contextual training uses `ComputeSemanticGradients`; annotation-presence training uses `ComputePresenceGradients`. Model selection, fetching, validation, caching, execution, descent, and model-version selection remain inside the runtime.

## CLI

Run host Python scripts from the repository root after the
[host setup](../../evaluation/README.md). The development or research-test stack
publishes the fuzzer on `127.0.0.1:50053`; prompt probes connect to the runtime
on `127.0.0.1:50054`. The fuzzer retains the training loop on the server.

Check fuzzer health, then train and persist a new model version:

```bash
python evaluation/run-fuzzer-tests.py health
python evaluation/run-fuzzer-tests.py train \
  --target 127.0.0.1:50053 \
  --model-id privoke-balanced \
  --prompt-count 32
```

Test the LLM layer through the runtime gRPC service:

```bash
python evaluation/run-fuzzer-tests.py test-prompts \
  --layer semantic \
  --prompt "My email is alex@example.com"
```

For an explicitly requested product end-to-end test or detector ablation, select
the full runtime or multiple layers. Keep these results separate from LLM tests:

```bash
python evaluation/run-fuzzer-tests.py test-prompts \
  --layer regex \
  --layer ner \
  --layer semantic \
  --model-id privoke-balanced \
  --regex-parallel \
  --generated-count 8
```

Available test layers:

- `runtime`: asks the runtime to run its complete configured detector set.
- `regex`: asks the runtime to isolate regex detection.
- `ner`: asks the runtime to isolate NER detection.
- `semantic`: asks the runtime to isolate its configured semantic backend.

Without `--layer`, prompt tests send only `semantic` and require exactly one successful semantic execution in the response. Empty or unknown selections fail. Repeat `--layer` to send an explicitly selected set in one RPC for product tests. `--regex-first` and `--regex-parallel` override the runtime's default ordering for that request. `--model-id` selects the streamed semantic model and defaults to `MODEL_ID` when set. Detector failures are written to the report from the runtime's per-layer response and cause the CLI to exit with status `1`; layers intentionally skipped after a regex `BLOCK` in an explicit product test are counted separately and are not failures. Historical full-runtime scores are not LLM-only evidence.

Prompt files can be JSON, JSONL, or text. JSON entries may be strings or objects with `text`/`prompt` fields.

The CLI writes a JSON dump for each prompt-test run and prints the full per-prompt JSON report. Each prompt entry includes the request text, optional expected classification, and each selected layer's elapsed runtime time plus observed classification/action/results. If any layer run fails, it exits with status `1`.

The host script writes dumps to `./dumps/privoke-fuzzer`. In Docker dev mode,
dumps use the same host directory through a bind mount. In the production stack,
`/workspace/dumps/privoke-fuzzer` is backed by the `fuzzer-dumps` named volume.
The service-local `src/cli.py` remains available inside containers with explicit
service-DNS targets. Rejected training requests exit with status `1`.

## Durable synthetic curriculum

An optional prepared curriculum enables grammar prompts, offline teacher
paraphrases, and fact-preserving evolution. Prepare it with
`evaluation/prepare-synthetic-curriculum.py`; inputs are checked against an opaque
protected-key index and a byte-pinned development endpoint. The final corpus is
never needed. Assistant-authored targets remain `assistant_provisional`.

Set `FUZZ_CURRICULUM_MANIFEST_PATH`, `FUZZ_CURRICULUM_STATE_PATH` and optionally
`FUZZ_CURRICULUM_REPLAY_FRACTION` (default 0.25). Split files are bound by SHA-256,
with globally distinct IDs, canonical text and parent families. The fixed
publication guard contains exactly 16 rows, and the replay pool at least 64.
Curriculum batches balance roles and clean/sensitive targets. Total requested
prompt count includes replay. `FUZZ_TRAINING_REPLAY_WEIGHT` sets its relative
example weight (default 0.35; finite values in (0,1]), separately from the row
fraction. Effective trainer settings are included in receipt fingerprints.

SQLite reservations retain batch IDs and per-model cursors across restarts;
retrying the same request reuses its batch, and a new request advances the cursor
even if its candidate was rejected. Receipt fingerprints include the manifest
digest. `curriculum_stage` selects `all`, `grammar`, `teacher`, or `evolved`;
`curriculum_hard_ids` is a JSON array of up to eight eligible TRAIN IDs. Guard and
replay IDs cannot be mined. Publication quality checks remain mandatory.

The default `curriculum_sampler_policy=deterministic_v1` preserves existing
allocation and requires `curriculum_sampler_seed=0`. Set request metadata
`curriculum_sampler_policy=seeded_family_v1` and `curriculum_sampler_seed` to an
unsigned 32-bit integer for seeded family/descendant permutations per epoch.
Keep this sampler seed stable across cycles; the trainer seed may change.
Seeded cursors have separate policy/seed namespaces and survive retries and
restart. Audits record sampler settings, positions/epochs, replay weight and
train/replay ID digests. Role/class quotas and within-batch uniqueness are retained.

The versioned resource `evaluation/datasets/synthetic-teacher-templates-v2.json`
uses complete authored evolved renderings and contextual contrasts at the same
row budget. Optional preparation `--assessment-resource` writes a separate
contextual endpoint outside all training, replay and publication-guard splits.
See the [audited improvement process and results](../fuzzer-curriculum-improvement-process-20261009.md)
for exposure distributions, provisional-label limits and controlled comparisons.

Automatic augmentation retains labels only for conservative transformations;
redaction and phone replacement are available explicitly, but are no longer
randomly applied while retaining an unchanged contextual label.

See the [continual-study instructions](../../evaluation/README.md#continual-synthetic-fuzzer-study)
for isolated Docker execution and before/after measurement.

## Subagent Tasks

Subagents working here should:

- add deterministic experiment fixtures,
- improve generated prompt coverage,
- add training-cycle integration tests with streaming and update services,
- keep gradient bounds explicit,
- preserve metadata needed to trace updates back to request IDs and training config,
- preserve the runtime RPC boundary for all detector execution.

The default dataset mixes challenging compound templates with independently labeled calibration phrases also used by model bootstrap training. The held-out split is disjoint within each adaptive cycle; this calibration overlap cannot establish generalization to unseen data.

## Periodic sampler configuration

To opt an existing curriculum deployment into seeded allocation, set the updater's
`FUZZER_CURRICULUM_SAMPLER_POLICY=seeded_family_v1` and
`FUZZER_CURRICULUM_SAMPLER_SEED=42` through base Compose or the service environment.
The sampler seed stays fixed across periodic cycles and retries, while
`FUZZER_REQUEST_SEED` continues to advance for new trainer cycles. The defaults
remain `deterministic_v1` with sampler seed 0; a nonzero deterministic seed is
rejected. Explicit seeded metadata is included in the durable request commitment.
`FUZZ_TRAINING_REPLAY_WEIGHT` is forwarded by base Compose and defaults to 0.35.
These controls require the existing curriculum manifest and durable state paths;
they do not install a curriculum or promote a model automatically.

Presence runtime attempts under `PRIVOKE_FUZZER_DUMP_DIR/presence-runtime` retain serialized actual requests/responses, request hashes, base identities and execution-validation status, including rejected and transport-unknown calls. Presence publication evidence also keeps immutable attempt copies beside its canonical logical-request trace, numeric guard diagnostics, and acknowledgments. Physical attempt copies are not additional logical training rounds.


## Opt-in FULL TRAIN backtracking

Add `--backtracking full_train_backtracking_v1` to the preparation command above,
with `--diagnostics train_before_candidate_v1` and either supported objective.
The source must already be FULL-capable. Preparation preserves weights, version
and trainability, changes the artifact checksum intentionally, and writes a
bounded preparation record binding the actual baseline checksum/fingerprint,
protocol bytes and helper source. Its SHA-256 is
`backtracking_preparation_sha256` in the separate provenance file. Preparation
still grants no fitting authority.

For an explicit FULL request, supply the existing objective/diagnostics
expectations plus `expected_contextual_training_backtracking_policy` equal to
`full_train_backtracking_v1` and
`expected_contextual_training_backtracking_preparation_sha256` from provenance.
The client sends these exact expectations in the versioned gRPC invocation
header `x-privoke-training-admission-v1`; the original header is bound into durable
request identity before reservation or committed-receipt lookup. Missing,
unsupported, duplicate or conflicting admission fails before the gradient.
The actual FULL artifact requires matching admission. Its flag is dormant for
HEAD, and an explicit HEAD backtracking expectation is rejected. Without the
artifact/header opt-in, existing defaults and candidate construction are retained.
The frozen single-writer assumption still applies.

One original raw gradient is computed. From that immutable direction, candidates
use the requested FULL learning rate multiplied in order by 1, 1/4, 1/16, 1/64
and 1/256. Each candidate is reconstructed before clipping, round-to-eight-decimal
update arithmetic and float32 transport; a previously clipped delta is never
rescaled. The first finite candidate whose TRAIN objective decreases strictly by
more than 0.00002 and changes an encoder coordinate is selected. This fixed
threshold exceeds the observed two-case serving/Torch loss discrepancy by over
12 times; it is not a global numerical-error bound. The guard is evaluated only
after selection, with the existing TRAIN exact-match floor and all guard and
publication gates unchanged. No guard-guided fallback occurs.

Returned `gradients` contain the selected transported delta. `learning_rate`
remains the requested rate, while `effective_learning_rate` identifies the
selected trial; the fuzzer publishes the returned values without multiplying by
either rate. Two bounded JSON values retain the original raw direction SHA-256,
shape-inventory fingerprint, coordinate count/norm/maximum, base loss and all
attempted trial rates/losses/clipping/fingerprints. `gradient_fits=1` counts the
single gradient separately from `backtracking_trials` and
`backtracking_semantic_examples` (completed rows).
`backtracking_forward_attempts` and `backtracking_attempted_semantic_examples`
retain attempted work separately: a failed forward never claims completed rows
or zero attempted model work. Structural errors propagate instead of being
relabelled as numeric no-improvement. For N TRAIN rows and t valid trials, serving
work comprises N baseline rows plus t*N trial rows, with guard work separate.
Selected diagnostics reuse these same predictions.

If all five trials fail, the typed runtime error
`TRAIN_BACKTRACKING_NO_IMPROVEMENT_V1` carries one gradient fit and the actual
TRAIN trial audit, no selected delta and no guard execution claim. The client
validates it and raises a known training rejection; no publication occurs.
Under `PRIVOKE_FUZZER_DUMP_DIR/backtracking-attempts/`, one immutable raw physical
attempt stores serialized request, original invocation header and response BEFORE
local admission; a separate linked verdict records acceptance, known rejection
or unadmitted evidence. Transport failure retains the request/error type with
unknown fit count. Persistence failure also prevents submission. A committed
retry returns its historical updater receipt without sampling or fitting; this
feature adds no automatic retry for rejected or unknown attempts.

Complete unprojected execution/cycle evidence remains durable before the existing
limited audit projection. Publication retains every gate, receipt, identity and
policy field under the unchanged 64-entry/2048-byte value limits. This feature is
an unmeasured training-method hypothesis motivated by two captured FULL
overshoots; it does not resolve the quality model's separate TRAIN-exact floor or
establish disclosure gains.
