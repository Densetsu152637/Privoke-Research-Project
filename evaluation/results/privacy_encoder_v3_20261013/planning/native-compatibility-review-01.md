# EN3-NATIVE-COMPATIBILITY-01

2026-10-13. **Fixed schema/interface answer ready for root review.** Read-only precheck while the new controller is being authored. Exact user objective: “can you now fine tune the encoders for each tier?” No inference, fitting, tests, legacy evidence re-audit, tracked writes or Git mutations. Existing frozen PH3 sources remain unchanged.

## Native schema permits the intended full-model exports

`shared/python/privoke_model/v3_contract.py:69` accepts the existing exact manifest keys and `scope=full_encoder`. Set `parent` to the PH3 selected manifest, `original` to its linguistic ORIGINAL ancestry and `evidence` to the new EN3 evidence hash. Nonzero heads and changed encoder/pooler arrays are allowed. All native tensor names, shapes, F32 dtype and full parameter counts must remain intact. Config/vocabulary bytes must still equal pinned pretrained source bytes. Additional training-version/device fields belong in hashed EN3 evidence/sidecars; adding top-level manifest keys violates the exact schema.

`extension/client-runtime/src/v3/model.py:59` checks the complete finite float32 safetensors inventory, asset hashes and native key set, then loads actual serialized encoder and head values. It neither demands zero heads nor compares encoder values to publisher originals, and has no Torch producer-version field. Thus there is **no schema-level obstacle** to native loading of EN3 full-model exports from PH3 selected ancestry.

The manifest `source.weights_sha256` remains immutable publisher ancestry; it must not be replaced with trained weights. Native response `backbone_sha256` at `services/pretrained-v3/src/runtime_server.py:87` is derived from that ancestry field. Clearly distinguish it from the actual EN3 encoder inventory digest. Actual model identity is bound by the manifest hash and current `parameter_fingerprint=manifest.blob`; EN3 evidence must additionally bind actual current encoder/pooler tensor inventories. Do not describe the unchanged ancestry field as proof of unchanged fine-tuned backbone weights.

## Version/device boundary and required new admission

Native `RuntimeServer.preflight` at `services/pretrained-v3/src/runtime_server.py:31` requires Torch base version **2.11.0**, plus pinned Transformers4.57.6 and other dependencies. A server launched inside Torch2.12+cu130 will be rejected. Preserve that guard; use a separately pinned native2.11 CPU inference process, while the new trainer truthfully records its actual2.12 CUDA environment. Neither manifest nor safetensors F32 arrays require the runtime to use the training producer's Torch build. This is a prospective compatibility conclusion, **not actual cross-version load/parity evidence**; selected/terminal artifacts still require actual2.11 native loading and fixed-sample parity before admission. Do not rely on cross-version optimizer `.pt` checkpoint portability to serve models: native serving consumes safetensors, config and vocabulary only. Resume belongs to the exact pinned training environment.

Existing PH3 helpers are not general EN3 admission:

- `privacy_heads_v3.py:253` `load_initial` insists on linguistic ORIGINAL/zero heads and freezes the encoder. EN3 needs its own exact PH3-selected loader.
- `privacy_heads_v3.py:299` binds PH3 policy/study and exact PH3 environment; `validate_export` at584 insists on `scope=heads`, parent=original, six-head checkpoint equality and frozen encoder proof. New full-model evidence must not be passed through these guards or falsely claim they passed.
- `privacy_heads_v3_serving.py:20` and the PH3 comparison registry call those PH3 validators. New EN3 admission/registry/serve wrapper is required; it may reuse unchanged native `PretrainedV3` and `RuntimeServer.AnalyzePrompt` after binding EN3 assets and2.11 CPU readiness.
- `services/pretrained-v3/src/checkpoint_store.py:85`/118 invokes historical `validate_execution`, fixed source policy/guard and publication logic. EN3's new optimization schedule/evidence does not meet that separate legacy contract. Keep research-only local export admission separate; do not patch the legacy validator, fabricate legacy guard evidence or publish through its registry as a bypass.

Native capability `source_closure` and the new EN3 controller's full transitive source closure may have different coverage; retain both with explicit names rather than conflating them. Preserve all159 frozen PH3 files. The new closure must bind actual working-tree bytes/transitive dependencies, including new wrappers, rather than implying HEAD alone reproduces them.

## Stable-code review checklist for the next gate

1. Exact PH3-selected ancestry/nonzero-head load; every intended encoder/pooler/head parameter included once and trainable; real text forward, no cached/detached encoder path; actual finite gradients and changed group inventories.
2. Global logical-batch CE/BCE normalization across16×4 accumulation and32-row tail; clipping and optimizer/scheduler once per update; dropout-off arithmetic equivalence fixture separate from active-dropout behavior.
3. Training dropout active, validation/export eval mode restored correctly; Python/NumPy/CPU/all-CUDA RNG captured; fixed supported deterministic CUDA settings before device initialization.
4. Explicit first-step/warmup98/planned2940 scheduler convention; two LR groups/decay exemptions; no reset schedule on resume or early-stop recomputation.
5. Epoch0 reference only, selected trained epoch>=1; strict>1e-4/earliest tie/patience/min5/max30 mechanics; baseline regressions retained without refit/promotion.
6. Full model/optimizer/scheduler/RNG/selection/count identity checkpoint; atomic epoch boundary/reconcile failure; uninterrupted-versus-resumed test; preserve every referenced full checkpoint and failed attempt.
7. Updated full-model global validation, TRAIN-only weights; no stale PH3 feature cache or DEVELOPMENT selection.
8. Selected/terminal complete native F32 exports equal their full checkpoints; source config/vocab unchanged; actual2.11 CPU load, prospectively fixed parity device/sample/tolerance and value/logit/action checks; no Classification object equality.
9. All six EN3 exports/audits frozen before explicitly reused DEVELOPMENT comparison; exact native identities/layer[4]/empty hints/errors inclusive; accurate inherited versus additional work and runtime/training environment reporting.

## Evidence and stopping point

Source locators inspected directly: manifest validator/`tensor_changes`/`validate_execution` in `shared/python/privoke_model/v3_contract.py`; `PretrainedV3.load` and model construction; native preflight/AnalyzePrompt; `CheckpointStore.admit_candidate`/stage; PH3 loader/protocol/export validator and adapter. No new external source is required for this local interface answer. Previous exact source hashes remain those in `privacy_heads_v3_20261013/planning/balanced-quality-runtime-diagnostic-01.md`; this review does not claim a new comprehensive source audit.

Instruction manifest unchanged: shared/leaf/critic/research/data-analysis/validation/coordination/Git owners plus project host-Python/semantic-only requirements. Root owns translating these requirements to the new wrapper and accepting actual cross-environment proof. No other native schema change is required or recommended. Stop after this precheck; stable implementation and artifacts remain unreviewed.
