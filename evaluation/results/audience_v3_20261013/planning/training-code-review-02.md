# AU3-TRAIN-CODE-REVIEW-02

Status: ready for root review; bounded PASS for repairs F1/F2/F3 and dependence-neutral reporting. Immediate manager and acceptance owner: `/root`; independent critic `/root/au3_training_review`, no children. This resolves the three blockers in `training-code-review-01.md` for the pinned repair below; it does not admit actual pilots, fits, native captures or FRESH scoring.

Workspace `D:/Git Repositories/Privoke-Research-Project`, branch `feat/dev-testing`, starting HEAD `62781a840a81f75f390d92682b6e7f8644342142`. Author source writes stopped before review. Sole persistent reviewer write is this ignored report. No tracked/Git/environment changes, actual model loads, inference, model fits or actual FRESH access occurred. Tests exercise Toy mechanics and explicitly authored synthetic RPC fixtures only.

## Reviewed stable repair

`implementation/training-02/handoff.json` SHA256 `952b7c5efc0cedfa4bc3d3c8e7b0361a66eba6fdfccd4f26989a1b2d2e20bfc4`; scoped delta `implementation/training-02/repair.patch` SHA256 `e2aa171f10e3dbbb657ca83370dad0a82284507e80af3a6b0153c3f0be5cfb8b`. Independently recomputed handoff/delta hashes, all7 live source pins and all7 retained pre-repair snapshots against training-01 handoff: all match. Four files changed; server/serving/controller sources remain byte-identical.

| Source | Repaired SHA256 |
|---|---|
| evaluation/privoke_eval/audience_v3.py | bcb67335ca3135f1ecd299a29f9e3945ed8566a9659768f5e3d4648621b1011a |
| evaluation/privoke_eval/audience_v3_comparison.py | ce790b09f86945b185cfe037eb60e818d16cc50a414dc9b1a4acc5626d7fc3d9 |
| evaluation/tests/test_audience_v3.py | dcc12d50b956fe8c86603646675dd43452617d30207e73d590ace71dfe72c88b |
| evaluation/tests/test_audience_v3_comparison.py | c52b0d7ea06804a959ffc37e4f022040a097f4f94d5411f0a75b83b86ea6bfb5 |
| evaluation/privoke_eval/audience_v3_serving.py | 772a4b582f60cb849c28e1ac6b85c183b15170c44f69a1fab8cca84e787e1ab0 |
| evaluation/run-audience-v3.py | c323368f673b9b1217c366926fffdff28f4363195eccc0fd5b966b37a00ecb74 |
| evaluation/audience-v3-server.py | bf4ebd13ff75b1aa95d3e553eb24eb761ff7c5d4fe76dee16a08f965560706a4 |

## Repair verdicts

**F1 PASS — invalid wire accounting and audit.** New AU3-only `response_outcome/attempt_record/audit_call/invoke` at `audience_v3_comparison.py:100–171` retain original request/response or transport error, timing and terminal record. Missing/extra actual layers and wrong native identity become `invalid_response`, preserve actual layers/metadata/reason, and have classification/action `None`. No valid classification is imputed. Requests still come from the explicit sole[4] helper. Retained outcome+timing can reconstruct a missing record without another RPC; an incomplete reservation remains blocked. Both evaluation and final audit now use these AU3 helpers; frozen historical helpers remain unchanged by the scoped patch.

Independent targeted regression verifies all three malformed responses retain complete evidence, count one error/one denominator/zero correct, reproduce through audit, and keep stub.calls exactly1 across replay/reconciliation. Additional independent six-entry final-audit harness retained real protobuf/timing/record files for one synthetic accuracy fixture per entry. Five replies were valid; `after-efficient` omitted actual layer. Actual `comparison.audit` produced6 synthetic accuracy cases, after-efficient joint0/1/errors1, paired efficient joint improved0/regressed1/net-1/N1. Rewriting only its terminal record to fake status `ok` with truth classification was rejected by raw reconstruction: `Raw RPC record differs`. Admission/data loading was patched to synthetic fixtures in this harness; no actual registry/model/FRESH payload was opened, and it is not an actual comparison result.

**F2 PASS — epoch-zero/RNG/AdamW evidence and real controller resume.** `audience_v3.py:182–257` now validates complete CPU RNG schema and Python/NumPy/Torch restore/round-trip while preserving auditor RNG; CUDA list must be empty. Checkpoint validation checks exact model keys/finite float32 shapes, counters, epoch0 initial tensor equality/zero-work/scheduler/empty optimizer state, exact AdamW groups against current model/policy, complete finite moments and correct update steps, and actual optimizer state restoration. The controller retains immutable epoch-zero receipt and binds that checkpoint through every later checkpoint/summary. `audit_training:593–659` verifies epoch0 and every epoch boundary and retains their hash inventory. No manual new approval gate was added.

Independent targeted test ran the real AU3 fit/resume/checkpoint/audit control flow on17-row CPU Toy data, effective8/micro3,5epochs/15updates. Uninterrupted, interrupted-before-epoch1 (epoch0 resume), and interrupted-before-epoch2 (epoch1 resume) final tensors were exactly equal. Actual on-disk checkpoint audit verified all6 boundaries. Rehashed checkpoint with RNG removed and missing epoch-zero receipt both failed. Separate AdamW moment/group/step mutations failed. This demonstrates mechanics on a Toy model, not actual CURRENT model or AU3 training acceptance.

**F3 PASS — harm counts and denominators.** AU3 `summarize:192–204` retains distance sums/comparable/errors and adds under_cases/over_cases. Independent one ALLOW→BLOCK case versus two ALLOW→WARN cases both sum overdistance2 but now report casecounts1 versus2. `paired:234–254` retains worsened counts/comparable/error_pairs and adds distance/case deltas among successful pairs. Targeted test checks overdistance delta2, overcase delta1, comparable3/error_pairs1. The same output replaces inherited `independent_groups` with `observed_groups`, adds observed_families and explicit dependence wording. Existing prespecified family/expression intervals remain qualified as sensitivity analyses.

No additional concrete blocker was found in this bounded repair delta. The prior serving/BEFORE admission conclusion is unchanged because those source hashes are unchanged; no broad re-audit was undertaken.

## Independent commands and results

From the assigned checkout, host encoder interpreter only:

```powershell
& 'evaluation/.venv-v3-encoder/Scripts/python.exe' -B -m unittest evaluation.tests.test_audience_v3.AudienceTraining.test_rng_validation_round_trip_preserves_auditor_and_rejects_incomplete evaluation.tests.test_audience_v3.AudienceTraining.test_optimizer_checkpoint_moments_and_group_binding_are_required evaluation.tests.test_audience_v3.AudienceTraining.test_actual_toy_controller_epoch_zero_and_epoch_one_resume_and_audit evaluation.tests.test_audience_v3_comparison.AudienceComparison.test_invalid_native_wires_are_terminal_incorrect_and_never_replayed evaluation.tests.test_audience_v3_comparison.AudienceComparison.test_action_distance_and_affected_case_counts_are_distinct -v
```

PASS5 tests in8.574s, exit0; tool result initial chunk `0d84e9`, final chunk `cbe2f0`. Temporary test directories were automatically cleaned by TemporaryDirectory. No whole historical suites were run.

Second host command was a PowerShell here-string piped to the same interpreter with `-B -`; exact command retained in reviewer tool transcript at stdout `FINAL_AUDIT_PROOF`/`PIN_PROOF`. It constructed a one-row synthetic protobuf fixture, six synthetic entries, actual AU3 invoke/summary/completion files in TemporaryDirectory; patched only `evaluation_rows` and TRAIN loader for synthetic admission; invoked actual final audit, then tested fake-valid record rejection. It also independently hashed current handoff/delta/live sources/old snapshots. Expected outputs all observed, no error; temp directory cleaned. Decisive stdout:

```json
{"FINAL_AUDIT_PROOF":{"actual_models_or_FRESH_loaded":false,"after_efficient_errors":1,"after_efficient_joint":{"correct":0,"denominator":1},"fake_valid_rejected":"Raw RPC record differs","paired_efficient_joint":{"denominator":1,"improved":0,"net_correct":-1,"regressed":1},"synthetic_accuracy_cases":6},"PIN_PROOF":{"all_previous_snapshots_match":true,"all_seven_match":true,"delta_sha256":"e2aa171f10e3dbbb657ca83370dad0a82284507e80af3a6b0153c3f0be5cfb8b","handoff_sha256":"952b7c5efc0cedfa4bc3d3c8e7b0361a66eba6fdfccd4f26989a1b2d2e20bfc4"}}
```

Author-reported full focused20-test PASS in encoder8.189s and native-study7.567s is retained at the pinned handoff. Reviewer independently ran the five changed behavioral checks above, not both full suites again. The final-audit harness is additional focused integration evidence for F1, not a replacement for actual later six-model scoring.

## Remaining gates and handoff

Actual normal/v3 network pilots, final integrated preparation admission, all three actual probes/full fits, immutable model preservation audits, selected+terminal exports and actual2.12/2.11 raw native VAL captures, six-model test seal/new FRESH accuracy runs, raw-result review, docs/paper alignment and Git integration remain unrun/later root-owned gates. Passing this repair review does not claim any model quality or promotion result.

Instruction-loading basis: full unchanged owners loaded at review01 checkpoint remain in context: canonical shared AGENTS, leaf, critic, data-analysis, research, coordination, validation, coding-standards, coding-conventions, git-usage and result schema; repository project semantic-only/host-Python/preserved-evidence requirements unchanged. No new owner trigger or policy gap. Work stayed within targeted repairs. No child, service, model workload or worktree created. Root owns integration worktrees and commit. Reviewer writes stop at this stable report; next action is root acceptance of this bounded repair and continuation of the actual milestone gates.
