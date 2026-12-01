# In-house raw evidence correction handoff v2

Source frozen for independent re-review. No actual datasets, fixture/key/model artifacts, RPC, catalogue, network or Docker operations. Retained configured gpt-6.1-sol Specialist/medium, balanced ceiling, manager/root. No descendants. Actual token telemetry unavailable.

## Immutable revisions and scope

Worktree D:/Git Worktrees/in-house-training-status/Privoke-Research-Project, branch codex/in-house-study-evidence. Original4a1ae3346211b2e6208e15a98218d34c4260aadc preserved. New correction18b1925c2a2ae490a401977aca1a6714bdb260b8; base programme source29a2301e9fbd7d4e7d407f1a20d93d3f7e113198. Clean after explicit three-path commit; source writes stopped.

Only the same three files changed. RAW=canonicalLF SHA256:
- evaluation/privoke_eval/in_house_study_evidence.py:75629c82a4726bfd3cb7738688bb84972c4e04bbc4a17567febf67bf0be421d9
- evaluation/evaluate-in-house-study.py:7986b9fad9484d320b449def63643c71fb8b3cf4a7527438ecd34d45ea3b27ac
- evaluation/tests/test_in_house_study_evidence.py:247084d97d6b51a7039ec9b324918cf71a04e4e35b10b053733e09e2fc28f3c8

Read full root independent review-v1 RAW2e18f94d2d2633a5bcace0d2956e815af23a20cc17e8aacb6e9d45eb828e1fc3. Its two material findings are addressed without scientific/model/policy/threshold/quota changes. Prior failed review and handoff remain unchanged.

## R1: shared pretest-to-test execution scope

New public require_test_binding(binding,*,pretest_receipt,selection_raw_sha256). The caller must pass the freshly REBUILT authenticated barrier receipt from full32 checkpoints,8 actual selected validation reruns and8 full48-case fixture assessments; an unchecked self-reported receipt is not authority.

Barrier derivation now enforces one scope across all three pretest phases and emits pretest_binding plus selection_raw_sha256 in the receipt. Scope exact fields: programme_sha256,control_binding_sha256,contextual_identity,source_revision,source_hashes,operational_hashes. Both source and operational maps compare in full, including all ten imported/caller sources and all six operational commitments. The context identity contains actualRAWartifact/checksum/transportedfloat32fingerprint. Derivation already joins original context and operational values to the ProgrammeContract and still does so.

The shared test guard compares all scope fields to the rebuilt receipt, programme SHA to receipt programme SHA, and selection RAW SHA to BOTH the supplied external selection reference and barrier selection commitment. It also reconstructs every captured binding and checks the exact32 checkpoint plus8live+8fixture metadata closure; captured selection phases must reference that same RAW selection. Test dataset RAW/order/class/group commitments remain explicitly phase-specific and are not replaced by validation commitments.

collect-test calls this guard after reconstructing/matching the actual barrier receipt, before opening the test scoring view. analyze-test invokes it for EVERY declared test binding before calling _load_set or opening any raw test collection/dataset, then checks the actual chosen identity/epoch/override against the exact frozen selection before reads. No surviving subset is accepted by the later all8 endpoint consumer.

CLI flag/trust-bundle/input schemas are unchanged from handoff-v1. The pretest receipt schema_version1 output now additionally has pretest_binding (six-field execution scope above) and selection_raw_sha256. Thus prior source receipt bytes cannot silently be accepted as new rebuilt receipts; root must freeze the new exactRAWreceipt after actual evidence construction. This is source/evidence repair, not test permission or a new experimental choice.

R1 tests extend the actual public full-size32/all8/48-case barrier test, using its genuinely recomputed synthetic receipt/selection. In both actual CLI branches, changed programme/control/context FP/source revision/source hash/configuration/runtime image/evaluator image/fixture rubric/fixture review/selection fail before dataset-read and collection-load sentinels. A valid test binding with DIFFERENT phase-specific dataset/order commits passes the scope guard. Protocol is already restricted to the one frozen protocol hash by CollectionBinding and is also included in the full operational map comparison. Source/RPC seams in these host tests are explicit synthetic substitutions only, never real provenance proof.

## R2: decision-to-retention relationship

New public verify_gate_retention(outcome,trace), called on every gated response by collector AND raw verifier before sealing any row. APPLIED PRESENT requires semantic layerOK with retained-resultsSHA exactly equal to trace raw semantic-resultsSHA. ABSENT requires canonical empty-listSHA. Regex/NER must haveOK executed status for APPLIED. NOT_RUN requires actualBLOCK/regexOK and bothNER+semantic skipped with exactly the producer's documented regexBLOCK reason and absent result hashes. Existing trace checks still require requested model/explicit threshold, no invented probability/identity on NOT_RUN, actual contextual/presence identities, finite probabilities and error-freeAPPLIED.

Producer evidence read: pipeline.py312-333 retains semantic_results on PRESENT or() onABSENT; grpc_server.py353-387 serializes retained and traced findings through the same detection-result converter. No runtime changes.

A new portable test reproduces mismatched PRESENT and ABSENT/nonempty retention and partialNOT_RUN shortcuts. The new actual generated-wire test calls verify_raw_collection over full2000-row rerun andtest inventories for valid threshold0 PRESENT and threshold1 ABSENT; for each, changes the first actual protobuf response to mismatched PRESENT retention or contradictory ABSENT/nonempty retention, recomputes all external frame/inventory hash commitments, and requires rejection before authenticated endpoint creation. It uses existing transparent synthetic source/artifact seams only; actual generated codec/request reconstruction/response bytes/retention guards run unmodified in Linux.

## Validation and remaining gates

Focused host suite:25 tests,18PASS,7SKIP,29.116s. Six generated protobuf checks skipped because host generatedprivoke/google protobuf are unavailable; onePOSIX descriptor/permission/path test skipped onWindows. No generated-wire/LINUX success claimed. All seven skipped gates remain mandatory for rootLinux with actual generatednamespace and zero skips.

After the final strict receipt-schema type check, the affected actual public full32/all8/barrier plus CLI-before-read regression was rerun alone:1PASS15.460s. StrictUTF8/AST/compile PASS all3files; actual evidence/analysis/contract source-code+defining-globals attestation PASS. gitdiff/cached-diffcheck PASS. Explicit3-path commit; clean.

Root owns independent re-review, actual generated-code tests/integrated suites and future controller/raw-job/image/catalogue/ACL gates. No real review pool, broad labels, fresh partition, fit, measurement or test release is supplied here. The prior dedicated image/gRPC pins and the separate12-source trainer contract meaning are unchanged. No controller source was edited.
