# Contextual cascade controller independent review

## Initial stable controller

Reviewed immutable commit `ce8c8b607aa292a05317ee65e9091c6ba48c8f2c`, controller LF SHA256 `d75a9d5f04b4db41d754cd896332ef995f978236a37beea76bd99c16323d2b08`, in `D:/Git Worktrees/external-pii-rpc/Privoke-Research-Project`. No Docker, live RPC, model mutation, or protected final access by this reviewer.

The five controller tests passed independently from immutable Git blobs, using in-memory imports and fake backends. They do not exercise the following failure barriers. The earlier combined 18-test count comprised 13 caller tests plus five controller tests; the separately integrated caller revision has 18 tests.

### Blocking recovery paths reproduced

1. `_run_group` checkpoint restoration checks only `admin_mutation_outcome_unknown`, ignoring `evaluator_job_outcome_unknown`. A fake first collection job marked evaluator outcome unknown and raised: one contextual restore was still issued. The final manifest did not claim successful restoration, but that does not make the intervening write safe.
2. `run_sequence` final restoration catches a timed-out restore which sets the admin outcome unknown, then continues the loop. Injecting this timeout on the first outer-finally restore produced three additional restore writes while admin outcome remained unknown.
3. `DockerBackend._job` does not cover an ordinary launcher exception with cleanup or uncertainty tracking. Injecting a nonzero launch failure left `evaluator_job_outcome_unknown` false and no job record. A partially successful Docker launch cannot be treated as proof of absence.

Smallest resolution: guard every subsequent model write with both uncertainty flags; stop the final restore loop immediately when uncertainty appears; handle every launch failure or malformed launch result with named-container cleanup and positive terminal/absence verification. Preserve failure rather than claiming completion if quiescence cannot be proved.

### Additional execution checks

- Root independently observed `compose ... images --quiet evaluation-tests` exit zero with empty output for the actual four-file Compose configuration. The initial `evaluator_image` implementation consequently cannot resolve the built evaluator image before mutation. Resolve the exact configured service image or inspect an intentionally named preflight container.
- The initial identity probe makes one immediate request after installation. The runtime cache TTL can make this falsely reject a new snapshot. A bounded retry must require APPLIED, error-free response/layers, and exact identities; merely returning identity fields is insufficient.
- `ensure_services` invokes unconditional `up` twice and does not inspect actual updater `FUZZER_PROMPT_COUNT=0`. Use healthy-service reuse and verify stopped writers plus disabled background prompting before any model write.
- The controller does not independently recheck all source/input bytes after the study. The caller rechecks its bound fit/control/data/source inputs each phase. Root can supply the final controller/protocol/source/input immutable-byte comparison; describe that separate evidence accurately.

These findings were sent to root, who assigned hardening to the sole controller writer. Review of the stable follow-up and affected fake-backend tests is pending. This receipt is not acceptance of a live run or a pipeline safety/promotion claim.

Telemetry: reviewer token usage unavailable through exposed tools.

## Hardened follow-up `3ec8ef1ee24d6a8bcec601d1bc02fa8770b8b68b`

Focused diff review and all 13 controller host tests passed independently. Both uncertainty flags guard every production install/restore, unresolved evaluator jobs suppress checkpoint restoration, and the outer restoration loop stops after an uncertain admin restore. Every named launch exception or malformed launch result now attempts cleanup and requires a positive absent-container check; failed cleanup preserves evaluator uncertainty. The exact configured Compose evaluator image is resolved without requiring an existing evaluator container. Existing service health checks are read-only, require `FUZZER_PROMPT_COUNT=0`, reject running presence writers, and inspect actual runtime TTL.

The readiness probe remained blocked: its reference to `pb.DETECTION_LAYER_STATUS_ERROR` does not exist because runtime layer status is a string. Root independently identified that API mismatch. This reviewer additionally required explicit optional threshold presence (an absent decision threshold otherwise reads as zero), semantic status `ok`, all visible layer errors rejected, and a strict bounded retry window. The sole writer is fixing these branches.

Prepared `probe-cascade-controller-identity.py`, SHA256 `d46f4f7968d3c494eb757187103decd85de1576afad3bcf7ca54a0e27daba348`, to execute the actual controller probe string with real generated protobufs and fake transport. Nine synthetic cases cover valid explicit zero and rejection of absent numeric fields, wrong label, nonfinite probability, wrong response ID, NER error, and skipped semantic status. Root owns execution in the evaluator container; no live RPC is involved. Root will separately record immutable source/input byte checks before and after the actual study.

## Final stable follow-up `1e3e222f63b35895823f714fb2f058090a437df8`

Focused review of `140a5e3` and `1e3e222` fixes clears the remaining source blockers. The probe requests only semantic, requires exactly one error-free `ok` semantic layer, exact response request ID, APPLIED, PRESENT at explicit zero gate threshold, all three optional numeric fields present and finite in [0,1], and exact contextual/presence identities. This matches the producer's requested-layer projection. Timed-out launches and malformed launcher IDs remain unresolved even if only absence is observed; restoration requires actual named-container removal and positive absence verification for those uncertain launches.

Immutable Git-blob host execution at final stable revision ran **15 controller tests: 14 passed, one skipped** because generated protobufs are supplied in the evaluator image. This corrects the reported 16-test controller count. Controller LF SHA256 `d97ecfa4db140002a4ffcc566fda873b55efdc423687732348b49b838bbf0a82`; test LF SHA256 `17ff4958d434deba3196d3ae0b571cee340ac9b8ad54c5b740db3e3ac9019aae`. Additional independent in-memory checks passed for malformed launcher ID holding uncertainty and each uncertainty flag preventing both model-write entry points before any remote call.

Preserved probe v1. Revised producer-shaped semantic-only `probe-cascade-controller-identity-v2.py`, SHA256 `97e2499ab6beda5db971c8e15d6fbc8173ef347bdd50c41fbf57cb250daa344d`, replaces its NER-error case with a requested semantic error and asserts semantic-only request projection. Root owns actual generated-protobuf execution and integrated Docker validation before live use. Actual runtime TTL 1 second selects a ten-second retry window; the accepted configurable TTL maximum 60 seconds permits a roughly 65-second overall probe bound, not a 60-second total bound.

No remaining material source blocker in this bounded review. Required real proof remains integrated caller/controller tests, generated-wire probe, actual evaluator/service image identities, all six calibration/validation barriers before development requests, exact four prior payload restorations, and root's independent immutable-input/source byte comparison. This review makes no deployment, default safety, provisional-label validity, or pipeline performance claim.

## First live attempt: readiness failure remains unresolved

Root reports 33 integrated Docker tests passed and all nine generated-wire probe cases passed. The first live attempt verified the frozen Linux fit and wrote four prior-payload backups, then failed its actual identity probe before any phase job. Root reports no unknown remote operation and successful admin restoration command exits, while the post-restoration identity probe also failed. These reports do not yet establish exact live serving identity or explain the readiness failure. The first failed attempt is retained; no performance result exists from it.

Read-only producer recheck found the probe compatible with current source: `pipeline.py` normalizes and returns only requested layers; its semantic-only request yields one semantic execution. A successful explicit-zero gate produces APPLIED/PRESENT with all three numeric optional fields, and `grpc_server.py` preserves their presence and contextual/presence identities. Therefore no source-contract reason supports relaxing strict readiness checks. Await actual forensic response fields and raw-hash comparison to distinguish producer error, source/binding/image mismatch, or identity mismatch; no cause is assigned here.

## Actual forensic diagnosis: artifact-to-wire float32 boundary

Independent stdlib `struct.pack/unpack` float32 conversion reproduced root's diagnosis for both frozen contextual controls. Current artifact raw-value fingerprint `bddadfb6abbf3e79672ee54c64de148f12fd13fc53ce813ebe406c3ed4f04ad6` differs from served-wire fingerprint `3b9b63c14e5a5e3e3a82051cdc349a3c9d452b156f355594e5f7b49cb215758c`; all three actual forensic traces exactly match the latter. Original raw-value fingerprint `558ed5d1e9c98ab80169dcdf0a187771cd3439c02c984e59c0ddd32d290e1d2a` differs from expected served-wire fingerprint `fec1a27b2252e01f659b5b856e5bdb124ef79b72f28995c7b3599f5ce0bd44c6`. Both controls have 36,500 stored values changed by float32 rounding.

This boundary is explicit in Go streaming server lines 84–89 and the protobuf repeated-float fields; the snapshot hashes the received values. Existing `run-ablations.py::verify_semantic_identity` already casts through artifact `float32` before computing the expected fingerprint. Cascade caller `contextual_identity` omitted that cast. The strict readiness failure was valid for the incorrect expected identity, not an actual serving-trace error. Root assigned only caller/test correction; no model, runtime, threshold, protocol, or calibration change is needed.

Independently checked the root forensic summary's three successful actual responses: one `ok` semantic layer, APPLIED/PRESENT, numeric optional presence, finite probability, and all presence identities match. Decoded each of the four original backup files and recomputed its SHA256: each equals the failed attempt's prior SHA and root's later live-current SHA. Together these supplement the failed attempt with exact payload and corrected current-context serving-identity evidence; the failed v1 manifest remains unchanged.

Count/hash-only audit `contextual-fingerprint-boundary-audit.json` SHA256 `b416f166587e35fd9678647fc6c953d4db464725ea869cafb1dc648d2d89728d`. Its scope explicitly attributes the live hashes and traces to root's forensic execution, while fingerprint/backup/hash recomputation was independent. Await stable caller correction review before another live study.
