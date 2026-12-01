# AU3-CODE-REVIEW-01 — automatic path

Status: ready for root review; **three actionable repairs required before code admission**. No tracked edits, model inference/scoring, fitting, Git mutation or descendants. The live runtime pilot remains queued and is not established by mocked tests. This bounded review stops after the findings below; final affected-delta review follows the owner's stable handoff.

Exact objective: “Go ahead and improve the audience training data according to your priorities and integrate this into the automatic fuzzer training pipeline for better case coverage for random training, fine tune all three v3 tiers again, and compare them against the current checkpoints on a fresh test set. Keep the originals and document the epochs for each component.”

Current instruction manifest: shared/leaf/critic/data-analysis/research/coordination/validation/Git owners under `D:/Git Repositories/Agent-Custom-Workflow`, plus `guides/coding-standards.md`, `guides/environment-configuration.md` loaded for this review. Project semantic-only/host-Python/evidence-retention rules remain applicable. Read-only primary checkout, prior observed HEAD62781a8 with unrelated dirty state preserved.

## Observed implementation

`FuzzerConfig.from_env` resolves ordinary deployment to AU3 when neither an explicit legacy dataset nor curriculum is configured; explicit legacy selection stays available. Dataclass construction defaults remain legacy for old direct callers. Default requester sends32 originals and enables both HEADS and FULL; it does not manually select AU3 rows. `_run_training_cycle` resolves configuration before reservation/receipt lookup, loads the trusted release and sends its snapshot through `generate_training_partition` to `_train`, which forwards it to `train_parameter_batch` and the actual expansion audit. FULL source IDs are separately namespaced. Both stages retain semantic training methods; this change does not route presence/binary training through audience truth.

Bundled release uses a compiled manifest hash, catalog/guard byte pins, TRAIN-only catalog checks, complete named/packed labels, fixed16 separate validation guards, immutable PH3 TRAIN hash and no TRAIN/guard normalized-text/group overlap. Custom environmental source paths require an explicit trusted SHA256; request source JSON does not choose arbitrary files. Renderer/loader rejects incorrect named truth, partitions, targets, action mapping and provenance. Generator deterministically produces24 new rows (four per audience) plus8 PH3 rehearsal rows per32 originals, samples without repeated source IDs within a cycle and explicitly fails unsuppliable counts. Same seed is replay, not new coverage.

`audience_schedule.py` provides a separate versioned V3 source mode. `schedule(..., sampler=None)` retains BC01; configured V3 server mode dispatches AU3 and binds sampler/release in its receipt fingerprint. Validation reconstructs exact deterministic wires and sidecars from the trusted release and verifies source/wire commitments. Source evidence admission dispatches by sampler; arbitrary unrecognized source modes reject. Guard records remain separate. Docker's existing `COPY services/privoke-fuzzer` packages the new `data/` catalogs/manifest/guard; `.dockerignore` excludes experiment/result trees, not that runtime data directory. No image build or deployment is claimed tested here.

## Required repairs

**F1 — Selected IDs overflow publication metadata at supported larger budgets (high confidence, reproduced without training).** `audience_coverage.audit_originals` returns complete `sampling_selected_ids` as JSON. `trainer.py` merges this into update metadata and service publication forwards it. Unchanged updater `services/param-update-service/app/validation.py:_validate_metadata` limits each value to2048 characters. Sampler-only host check using seed42 and the bundled release measured989 characters for32,1971 for64,7930 for256. The256 case is explicitly supported and tested by the new mechanics suite, but cannot pass the updater boundary; it would fail after unnecessary gradient work.

Minimal repair: retain complete selected/expanded IDs and source provenance in durable execution evidence/sidecar; publish compact count/digest/reference metadata within unchanged updater limits. Verify32/64/256 payload metadata against the real updater validator, not only the sampler. Preserve full auditability; do not enlarge historical product limits as a workaround.

**F2 — Normal AU3 fingerprint omits sampler implementation binding (high confidence from source).** The new normal branch fingerprints serialized request and resolved training settings, strategy and audience manifest SHA, but not renderer/sampler/invariant-transform implementation bytes/version closure. The accepted plan called for config/source-byte bindings before receipt lookup. Changing implementation with the same catalog/manifest can therefore reuse an old fingerprint despite different generated/expanded work. V3 source sidecars already retain source hashes; normal AU3 lacks equivalent binding.

Minimal repair: derive a compact implementation closure hash/version pin for relevant renderer/sampler and transformation sources, include it in AU3 resolved fingerprint before reservation/receipt recovery and retain it in compact audit metadata plus full durable evidence. Verify changed release, strategy, effective training config and implementation binding fail same-request fingerprint matching; same bytes/settings replay safely. Legacy explicit paths need not change their historical fingerprints.

**F3 — Actual audit does not enforce the promised role composition (high confidence, mutation accepted).** `audit_originals` verifies total AU3 rows per audience and all10 primary categories, but not the advertised per-audience two actual disclosures + one hard clean + one mild/control-source row, nor declared rehearsal role counts. `audit_expanded` derives its expected stream from those supplied originals, so does not repair missing original role checks.

Sampler-only mutation: generated a valid seed42/32 batch, replaced one hard-clean AU3 row with an unused valid actual-disclosure row in the same audience and recreated its allowed generation metadata. `audit_originals` ACCEPTED. Both source truth and class count remain valid while the hard-clean contrast quota is lost. Current generator does produce the intended roles; the defect is the claimed validation of actual consumed coverage.

Minimal repair: check role counts per audience at each supported whole32 budget, exact8/32 rehearsal count and its4/4 sensitive/clean balance, in addition to existing category/audience/source checks. Add a valid-source-row replacement regression, not merely a malformed row test. Keep the sampler's allowed mild-or-clean auxiliary slot semantics explicit.

## Checks and limits

Read the eight new `evaluation/tests/test_audience_v3_data.py` behaviors and relevant existing partition/underlying/BC01 source checks. The new real-generator default-requester test covers both scopes up to `_train`, then deliberately raises `StopAfterConsumption`; it does not establish network gradient computation, actual semantic execution, publication or receipts. The source tests establish reproducible row dispatch and reject several source/wire mutations. Existing reported8data+15partition+8underlying+2BC01 passes were not re-run without a need. No overall test-PASS or runtime pilot-PASS is inferred from test source or reported counts.

Independent host `evaluation/.venv-v3-study/Scripts/python.exe -` checks (both exit0) imported only the data sampler/target helpers: (1)32/64/256 selected-ID metadata lengths; (2)valid hard-clean→actual replacement accepted by actual audit. No model or fresh dataset was opened/scored by these checks. Commands/decisive results are specified above and reproducible from the pinned bundled release. Final source writer may update the files in response; below are checkpoint bindings, not a final frozen source seal.

## Observed source checkpoint hashes

| Path | SHA256 |
|---|---|
| services/privoke-fuzzer/src/prompt_generation/audience_coverage.py | 408d8d4935f4991eade9fd7170b6135f525f06402f6a917ea204e41af3384846 |
| services/privoke-fuzzer/src/config.py | dca70df2c68b9920c19e269bba71de8b8ef6765d6929e753f82e16b86f742ae3 |
| services/privoke-fuzzer/src/prompt_generation/generator.py | 7f77c53d21fa2477d35390fb5372477699e8105d110fc5eb6cc5e9ac83331bb4 |
| services/privoke-fuzzer/src/fuzzer_service.py | 085ddc9945545131c25751861df9f5d9796fa0537ac1c146604354f4b176f8b1 |
| services/privoke-fuzzer/src/training/trainer.py | cbea770c8b6666fe367046f10e88ec65d467cb3d640e0429391e1de686cb0016 |
| services/pretrained-v3/src/audience_schedule.py | 163b8fe393583f4120e9dbc58b968bbebc6b008ca23c6a6632d1894d0cc0e0e0 |
| services/pretrained-v3/src/fuzzer_training.py | b2fd6dfc3cc403e765ded0113642abe8d2c89c0413f3219c77ac0afc729f0944 |
| services/pretrained-v3/src/fuzzer_server.py | fea1eec62b31f9c4abc6728e44e4c833adbaee3c5501f2501e74a0488088ce4c |
| services/privoke-fuzzer/Dockerfile | 19b2ee253047860f911dc023b164ea1236c341473154c39b1b2973330979134b |
| .dockerignore | d70f96420579e6c0ec359a1f39678eeeb7c0b53044110fc3e0e8d45be34d5f54 |
| evaluation/tests/test_audience_v3_data.py | 6f9c6a9ce0352ee64bbdc4ca1b99691ac75bbbf0692b8e2a36d2f3716d95f860 |
| services/privoke-fuzzer/tests/test_training_partition.py | bb0a803033d91ba4487b77bc3d6ebfc6999d6c4c617252d221f264546633c9b9 |
| services/privoke-fuzzer/tests/test_underlying_cycle.py | 3a18442e0f27856e83a566d9843d01fa57944fcb2e9f0d676df526347483d0b6 |
| evaluation/tests/test_pretrained_v3.py | 526125a371dcf8fdde5186a7be8d3926e0cd26b0f346d5597cd63464225ae798 |
| services/param-update-service/app/validation.py | 850890adfcbb3d198372f800c5f952c1b971272f0b2f235d97414b875babcd1f |

No other material automatic-path defect is pending from this bounded pass. Root owns repair assignment, stable delta/source admission, later actual journaled semantic HEADS/FULL pilot and final new source closure. Do not reinterpret this review as permission to alter originals or historical BC01/EN3 protocols.
