# AU3-TRAIN-CODE-REVIEW-01

Status: ready for root review; NOT ADMITTED until F1–F3 below are repaired and the affected checks pass. Immediate manager and acceptance owner: `/root`. Reviewer: `/root/au3_training_review`, independent read-only critic, no children. Reviewed checkout `D:/Git Repositories/Privoke-Research-Project`, branch `feat/dev-testing`, HEAD `62781a840a81f75f390d92682b6e7f8644342142`. No actual model load, inference, fit, native capture, FRESH scoring, environment change or Git mutation occurred. The only owned deliverable is this ignored report.

## Stable reviewed revision

Author handoff `implementation/training-01/handoff.json` SHA256 `05d2dbab4a9c791e50c8aff491e21522e3a37d82eee1ffef2d7d951eb6930d21`. Independently recomputed all seven source hashes; all match:

| File | SHA256 |
|---|---|
| evaluation/privoke_eval/audience_v3.py | e11ff1a48d52657a2e29ed9b51fe2cd0390d690d0db7b6759ba51070822c6c23 |
| evaluation/privoke_eval/audience_v3_comparison.py | e0fc8b672fca794633fff06d7c284fb478cd7dda46a1644565369799a9b3a9cd |
| evaluation/privoke_eval/audience_v3_serving.py | 772a4b582f60cb849c28e1ac6b85c183b15170c44f69a1fab8cca84e787e1ab0 |
| evaluation/run-audience-v3.py | c323368f673b9b1217c366926fffdff28f4363195eccc0fd5b966b37a00ecb74 |
| evaluation/audience-v3-server.py | bf4ebd13ff75b1aa95d3e553eb24eb761ff7c5d4fe76dee16a08f965560706a4 |
| evaluation/tests/test_audience_v3.py | d28285770b6111a67840a63efc0ab37130f3db816de02946b8f78d638dedec51 |
| evaluation/tests/test_audience_v3_comparison.py | fd4f0a2d675678f730b650876f0355c65ad2b7f2dbff44d01dea8221d901d363 |

Accepted inputs read: `planning/training-design-01.md` SHA256 `68361ca56071c6412acf16fab7ebaed14a69d1d3976c394a6f1477812edb5f82`; `planning/root-plan.md` SHA256 `5f37beccea1b8f6c6b02dfbfa1b586dc8c1e81a145c08d60bc71c369b14f704a`; `planning/protocol-risks-01.md` SHA256 `692b327540e8f070e5dbc2d8a31ef3d379b6b6a909a47e561a1cf1fcdedcef06`. AU3 release pin is `41cfd9e476f3d0a17c2a4997efab2afbb6b044c5fbd55217b0614525a2571fe0`, TRAIN9360/VAL1560/FRESH1560. Planning and ancestry were verified against live source; prior memory was only a discovery lead.

## Consequential findings

### F1 — Invalid native execution cannot become a retained error case (high, confirmed)

Location: `audience_v3_comparison.py:187–191,208–211` calls frozen `privacy_heads_v3_comparison.invoke/audit_call` directly. In the imported helper `privacy_heads_v3_comparison.py:233–260`, `response.pb` is retained before `response_record` checks identity and actual sole layer. A `ValueError` from those checks exits before `timing.json` and `record.json` are retained. `audit_call` cannot reconcile that attempt, and a second invoke rejects the existing `request.pb` as an unknown reservation.

Model-free fake-stub injection separately exercised missing actual layer, actual layers `[4,1]`, and wrong native model version. Each failed with only `request.pb,response.pb` retained, no terminal record, and the second call failed `Unknown reserved RPC outcome; reconcile without replay`. This is correct rejection of success, but it prevents the promised full error-inclusive denominator/comparison from completing. The existing synthetic tests validate request construction and cross-version rejection, not this evaluation failure path.

Smallest correction: add AU3-owned invoke/audit wrappers; preserve the frozen historical helpers. Retain request, response/transport outcome, timing and a terminal invalid-response record with reason and actual layer/identity information. Invalid responses remain incorrect for every accuracy metric and cannot be silently replayed. Audit must independently reclassify the raw wire as that same invalid outcome; completed transport and malformed-response attempts should be reusable without issuing another RPC. A reservation lacking sufficient outcome evidence must still stop for reconciliation. Add focused missing/extra-layer and identity mismatch tests through AU3 evaluation and audit, showing full denominator accounting and zero replay.

### F2 — Training audit can pass checkpoints with no RNG or epoch-zero state (medium, confirmed audit gap)

Location: `audience_v3.py:269–271` saves epoch zero but discards its hash; completed epoch loop saves RNG at `281–285`; `audit_training:502–554` starts with epoch1 and never reads or validates any RNG record. Its optimizer check at `540–543` verifies IDs/count/steps, but does not prove that the complete optimizer/RNG state is restorable. Thus a passed audit is weaker than the specified epoch-zero and epoch-boundary resume evidence.

Synthetic proof used actual CPU Toy training for five epochs and 15 optimizer updates, with genuine model/optimizer/change/gradient/scheduler/selection records. Every checkpoint's RNG field was deliberately absent, and there was no epoch-zero checkpoint or receipt. Mocked only the outer `training_state`, filesystem reads/hashes/retention, native verification and identity plumbing to isolate the audit loop. `audit_training` returned `status='passed'`. This is NOT evidence of a defective actual AU3 fit: current fit code writes RNG and restores it. It establishes that the independent acceptance audit does not check the required evidence and can approve a run whose checkpoint cannot resume.

Smallest correction: retain an immutable epoch-zero checkpoint receipt/hash and audit its exact initial model, empty optimizer work, schedule/counters and CPU RNG. Audit complete checkpoint schemas and optimizer tensor/state/group bindings against the actual model/policy; validate that Python, NumPy and Torch CPU RNG records restore and round-trip while restoring the auditor's own state afterward. Check every retained epoch boundary, including required CPU-only CUDA list, and retain focused actual-controller epoch0/epoch1 resume equivalence evidence. Missing/invalid RNG and missing epoch0 must fail before native/test admission.

### F3 — Action harm output omits affected-case counts (medium, confirmed delivery gap)

Location: `audience_v3_comparison.summarize:117–124` returns frozen `raw.summarize` action distances unchanged. Imported `privacy_heads_v3_comparison.py:221–227` emits only under/over distance sums plus comparable/errors. The agreed output requires both severity-distance sums and counts. One overrestricted ALLOW→BLOCK case has overdistance2; two ALLOW→WARN cases also total overdistance2. Current output cannot report how many cases were harmed from this metric. Paired worsened-case counts from `raw.paired` do not supply each model's affected-case count.

Synthetic records produced `{'under':0,'over':2,'comparable':1,'errors':0}` for one BLOCK and `{'under':0,'over':2,'comparable':2,'errors':0}` for two WARNs. Add explicit underrestricted/overrestricted case counts to AU3 summarize, retaining sums and successful-comparable/error denominators. Add paired sum/delta summaries if desired for the agreed severity reporting. This is an AU3 extension; no frozen-helper edits are needed.

Related narrow reporting correction: inherited `raw.summarize` also emits `independent_groups` (`privacy_heads_v3_comparison.py:225`). AU3's accepted amendment explicitly does not assume `group_id` independence. Rename that inherited field to `groups`/`observed_groups` in AU3 output; retain the correctly qualified family/expression dependence sensitivities. This is not a separate blocking finding.

## Reviewed behaviors without additional defect found

- Full continuation admission pins the three CURRENT EN3 selected manifests and independent ORIGINALs; validates manifest/assets/config dropout. Copies remain under the new model experiment tree. BEFORE entries resolve to these pinned independent initial copies, not PH3 parents or old raw accuracy imports.
- Recipe delegates unchanged full-parameter arithmetic with explicit AU3 dynamic policy: CPU4, float32 deterministic seed42, dropout.1, AdamW encoder/pooler2e-5 and heads1e-4, effective64/micro16, global CE/BCE denominators and clipping1. TRAIN9360 gives147 updates/epoch, tail16, warmup147/max4410. Selection uses only new VAL, min5/max30/patience5/delta1e-4, trained epoch>=1. Actual all-group probes and fit evidence remain unrun.
- Prepare binds actual data review plus both normal/v3 pilot evidence and integrated source closure before model workload admission. Validation opens TRAIN/VAL only; it does not call FRESH loader. Probe-updated candidates are kept separate from fit initials. Full epoch checkpoint writes and explicit-resume path are present; F2 qualifies the independent audit claim.
- Selected and terminal exports bind full arrays to checkpoints, native manifest, CURRENT parent/ORIGINAL, new evidence and component epochs. Selected inherited encoder/pooler19/14/4 and heads31/21/8 are distinct from completed EN3 work24/19/9; upstream pretraining remains unknown.
- Actual cross-version capture implementation records NEW VAL16 raw requests/responses/logits/values for each selected+terminal export in both2.12 and2.11 environments. Verification binds artifacts/sample order and native identity, checks CPU4/determinism/ancillary versions, finite logits atol1e-5/rtol1e-4, exact classifications/actions and confidence.001. Same-environment parity is separate. Actual six-pair captures remain unrun.
- All-tier training/export/native seals plus root postfit/test gates precede the FRESH loader. Registry has six new BEFORE/AFTER entries; no old DEVELOPMENT prediction import is used. Request IDs bind registry/model/case/index, layers explicitly[4], no hints or presence gate. F1 qualifies failure accounting.
- Serving admission checks native2.11 preflight, pinned native artifact and identity, strict assets/tensors on load, eval/no-grad CPU model, exact registered checkpoint/model selection and requested sole layer4. Fit/status RPCs are disabled and service binds loopback. BEFORE admission is structurally as strict as AFTER; it does not claim historical validators admit AU3. Actual server readiness and all six native loads remain unrun.
- Visibility/sensitivity confusion and per-class/error-inclusive recall include P4/P3; category errors are disclosed as failed positive FN without claiming a predicted negative. Paired gains/regressions include errors. Both prespecified seed42/2000 family and audience-expression clustering sensitivities are reported with unavailable intervals for fewer than two groups and explicit crossed-dependence limits.

## Decisive verification record

All proof commands ran from the assigned checkout with host `evaluation/.venv-v3-encoder/Scripts/python.exe -B -`, receiving a PowerShell here-string on stdin. Exit0 for both commands. No source module was modified or actual model loaded. No proof wrote disk files.

1. Exact command is retained in this agent's tool transcript at the `functions.exec` invocation whose stdout begins `PINS` then `RPC_PROOF`: loaded only AU3/imported modules and generated protobufs; recomputed all7 hashes from author handoff; patched `raw.Path` to an in-memory path and `raw.core.retain` to a dict; fake AnalyzePrompt responses injected missing/extra layer and wrong identity. Actual results are the three F1 exceptions/reservation failures above. Interpreter startup/configure_repository only; no inference server.
2. Exact command is retained in this agent's tool transcript at the `functions.exec` invocation whose stdout begins `RESUME_AUDIT_PROOF` then `ACTION_COUNTS_PROOF`: `Toy,rows` imported from `evaluation/tests/test_privacy_encoder_v3.py`; actual `en.make_optimizer/train_epoch/change_proof` ran with17 synthetic rows, effective8/micro3 and5epochs; policy updates3/epoch and15total, min/max5. Stored model/optimizer records in Python dicts, omitted RNG/epoch0, and injected dict reads into `au.audit_training`; output `actual_toy_training_epochs=5,actual_toy_updates=15,rng_present=false,epoch0_retained=false,audit_status=passed`. Same command exercised the F3 one/two synthetic harm cases. Toy execution is a mechanics proof, not a CURRENT model or AU3 fit/probe result.
3. Author's15 focused tests PASS both environments are retained at pinned handoff. They were read, not redundantly rerun; no whole historical suites executed. Review uncovered additional failure-path/audit assertions absent from that suite.
4. Read-only Git preflight confirmed expected HEAD/branch, many pre-existing dirty paths and empty own changes. An additional detached integration worktree is root-owned; reviewer created none and has no cleanup ownership. No commits/staging/push performed.

## Instruction checkpoint and boundaries

Full file reads loaded canonical `D:/Git Repositories/Agent-Custom-Workflow/AGENTS.md`; `workflows/AGENTS.leaf.md`, `profiles/AGENTS.critic.md`; `workflows/AGENTS.data-analysis.md`, `workflows/AGENTS.research.md`; `guides/subagent-coordination.md`, `guides/validation.md`, `guides/coding-standards.md`, `guides/git-usage.md`, `guides/coding-conventions.md`; selected compact result schema from `templates/subagent-result.md`. Repository `AGENTS.md` and supplied project instructions loaded. Bounded nested `AGENTS.md` discovery under evaluation/models found none. No unavailable policy owner was substituted silently; canonical D: owner is the manager-directed replacement for moved C: path.

Scope stops at this code review. Actual network pilots, prepare/probes/fits, retained all-tier model/native proof, six new FRESH runs, final docs/paper and Git integration remain root's later milestones. No quality gain or model acceptance is inferred. Root received early F1 and all F1–F3 findings and requested repairs in the new7 files only, leaving frozen helpers unchanged. Next owner: implementation author repairs; this reviewer can independently recheck the targeted stable delta when assigned. Writes stop after this artifact; no owned process/resource remains.
