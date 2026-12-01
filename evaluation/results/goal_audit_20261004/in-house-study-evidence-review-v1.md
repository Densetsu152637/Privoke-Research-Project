# In-house raw evidence independent review v1

Verdict: **NOT CLEAR** at frozen result `4a1ae3346211b2e6208e15a98218d34c4260aadc`. Two material endpoint-boundary gaps remain. This receipt grants no training, model installation, live collection, dataset access, or test authority. Review role: independent critic, immediate manager `/root`, configured gpt-6.1-sol Specialist/high under balanced ceiling; no delegation.

## Scope and frozen inventory

Reviewed assigned checkout `D:/Git Worktrees/in-house-training-status/Privoke-Research-Project`, branch `codex/in-house-study-evidence`, base `29a2301e9fbd7d4e7d407f1a20d93d3f7e113198`, with author stopped. Read root AGENTS.md/research instructions, coding/Git guides, docs index/evaluation/training/plan and relevant evaluation/runtime/shared/model READMEs. Read all three new files, relevant actual public selection/live/endpoint/barrier schemas, shared artifact/fingerprint/presence/scratch validators and producer grpc/pipeline code. No model, real dataset, fixture, protected key, final data, catalogue, serving state, network or Docker access. Only this NEW ignored receipt is written; source unchanged.

Exact SHA256 over consumed source RAW bytes:

| Path in assigned checkout | RAW SHA256 |
| --- | --- |
| evaluation/privoke_eval/in_house_study_evidence.py | c52c426eb0d98eaf7ae72194f01bb5ac232d22626526285d08a920d896bacf15 |
| evaluation/evaluate-in-house-study.py | 52c4ab7fbadfadfd1cca8974143406389fc4b0fbd9be41e8729a2543d50d1b2b |
| evaluation/tests/test_in_house_study_evidence.py | f420b6fe8e0bc811d263e522610bc9904832eea9c8fba0541e156d2a2c8163ea |
| evaluation/privoke_eval/in_house_study_analysis.py | d4f33a4f3107ee5a99c90d5c4ae0775c1967bab0ff520982455c5b8b1207f65a |
| evaluation/privoke_eval/in_house_study_contract.py | 92b347de1ab9223e898e6dcc9afd413bf8daa63aa0074924547357372f6373e3 |
| shared/python/privoke_model/artifact.py | 3b8b93bc1ab3267bdc24408755ab96e558b73ae7241c0223a5ae617019a73750 |
| shared/python/privoke_model/fingerprint.py | b4fe41b4c802e6a15f911c67ba05c2ce6e80247e7b08f231cf46e0e059048118 |
| shared/python/privoke_model/presence.py | 1f7f69952d13ed2c2fe6943aec5d44f1a1fc2f84f40a47b350dc9c85a44ba46e |
| shared/python/privoke_model/scratch_presence.py | 5ffd2c56d0af75266aaa49446eb5b1d77ad6c3e19c36c553f65973dc9b92482b |
| shared/proto/privoke/v1/runtime.proto | 99c992d674af2db2fd090d1aa24089b87a776596fd822ba64abc0812f24a05e1 |

Root design receipt RAW `fcef9bc780708b5775caf52f8a5ae402c666d7ba9455498b57861060e845bee0`; frozen handoff RAW `f8290c8d73fe7a62ee49508b4f8ef52054fc0e5f2989474816f7909d8d4d0ea0`; both recomputed and fully read. Generated sources are unavailable on this Windows Python host and not assigned externally frozen here. Actual Linux generated-code/source/image pins remain root-owned.

## Findings

### R1: join the test phase to the authenticated pretest bindings before opening test data

High confidence. `evaluation/evaluate-in-house-study.py:114-121` rebuilds the raw pretest barrier and compares its receipt bytes and programme SHA, but never compares the test binding's operational/source/control/context commitments with the pretest collection bindings/programme. `require_selected` verifies arm artifact/epoch/threshold and control SHA only. A test binding can retain the accepted programme, selection and barrier SHA while changing effective_configuration (or another operational commitment). `_collections` only enforces consistency inside each phase. In `analyze-test:145-155`, the same missing join persists; selection input is also not explicitly required to equal the barrier's selection RAW reference. `endpoint_input:706-709` drops every binding field.

Decisive synthetic consumer probe recomputed the real public full32 checkpoint selector, all8 selected live parity and all48 fixture structural barrier through the existing full-size test. It captured the actual resulting receipt/selection, used `dataclasses.replace` to produce a valid collect-test binding with only effective_configuration changed to another valid SHA, and executed the actual CLI `run`. The RPC/output/input source seams were in-process test doubles, restored afterwards; `_input` supplied the actual recomputed selection/receipt and a dataset read sentinel raised before any file was opened. Result: `PHASE_BINDING_COUNTEREXAMPLE: changed effective_configuration reaches test dataset read`. All8 test authenticated emulators with that same changed binding also passed `endpoint_input`. This isolates omitted branch validation; it is not a real raw-service or hostile-code attestation claim.

Impact: the accepted frozen pretest programme does not constrain which runtime/configuration/source/context binding the test consumer accepts. Externally pinning the outer bundle proves what bytes were supplied, but does not enforce their scientific equality to the already accepted programme.

Smallest resolution: one explicit test/pretest binding join, called before opening the test dataset and again in analyze-test, that compares programme, barrier selection RAW commitment, control binding, contextual identity, source revision/hashes and all operational commitments to the rebuilt authenticated pretest receipt/programme. Dataset commitments remain phase-specific and must be externally pinned correctly. Add negative consumer tests for changed fields and an alternate selection reference; all should fail before the test read sentinel.

### R2: enforce the test trace's semantic retention relationship before producing an endpoint

High confidence source finding; generated-wire counterexample delegated to root's Linux environment. `verify_raw_collection:657-658` for rerun/test merely stores separately validated gate and outcome. `endpoint_input:706-709` discards the gate. The public `analyze_paired_endpoint` validates outcome only; it cannot detect contradictory gate/results data. The fixture branch already performs the missing relationship at lines652-656, and the actual selected-live consumer independently checks it at analysis lines473-480.

Actual runtime producer `extension/client-runtime/src/pipeline.py:313-333` emits raw semantic results in the trace and retains exactly those results on PRESENT or an empty result tuple on ABSENT. `grpc_server.py:353-387` serializes these as the same RuntimeDetectionResult representation. Therefore an APPLIED ABSENT trace paired with nonempty returned semantic results (or PRESENT with different retained findings) violates the real public producer contract but is not rejected by the test consumer. Valid model identity/probability/threshold and zero layer errors do not establish this relationship.

Impact: corrupted or regressed gate execution can enter the supposedly fixed all8 endpoint as a complete gate result and alter its classifications without a consumer failure.

Smallest resolution: check every APPLIED test outcome semantic-results hash against trace raw-results hash for PRESENT and canonical empty-list SHA for ABSENT before authentication/endpoint adaptation; retain exact documented NOT_RUN/regex shortcut relationships. Linux tests must use actual generated request/response bytes, correct identity/request/inventory/dataset commitments and both contradictory cases, plus valid PRESENT/ABSENT/threshold0/threshold1 controls.

## Evidence that passed and remaining boundaries

Independent `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_study_evidence.py -v`: 23 total, **17 PASS, 6 SKIP**, 26.807s. Skips: five actual generated-wire checks (google/protobuf/grpc/privoke bindings absent on host) and one POSIX FD/path/permissions check. No Linux success claimed by this reviewer. Root must run all23 with generated current namespace and zero skips, and rerun affected suites after repairs.

Source review supports exact request construction/ID/text/hint/order commitments, original undecoded response capture before parse, closed RAW inventory/hash reconstruction, unknown-field/required-classification rejection, optional evidence absence, explicit threshold presence0, finite actual probability and both typed identities, documented NOT_RUN reason/absence semantics, raw finding hashes derived from actual protobuf dictionaries, all32/all8 closure, real public selection/live/fixture structural calls and claim-versus-RAW hash distinctions. Actual producer mapping, optional protobuf fields and float32 transported fingerprint arithmetic agree. AuthenticatedCollection seal detects ordinary dataclass replacement/copy-mutation; imported function/method defining globals are checked. Python local seal/source checks do not establish hostile same-process security or remote image authenticity, as handoff correctly states.

Trainer contract identity is correctly separate from ProgrammeContract.sha256, with the externally RAW-pinned fit inventory joining its12-source digest to artifacts. Real named job/resource/source/image/catalogue truth, completed reviews, converted scoring views, fresh allocation/protection and test accessibility remain external root/controller gates. This source review neither supplies nor waives them. The minimal scoring view does not claim category/visibility/action ground truth from binary labels.

Review started 2026-10-04 10:19:16 UTC. Token telemetry unavailable; no estimates. Root owns cumulative timing/token report. Writes stopped after this immutable receipt; repair requires a new source freeze and a new review receipt.
