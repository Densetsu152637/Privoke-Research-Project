# AU3-GIT-DEPENDENCIES-01

Status: actionable prerequisite commit plan, ready for root review; **not proposed-tree validation or commit acceptance**. Exact user authorization for this additional boundary: “Include required existing changes after review”. Original AU3 objective remains in `protocol-risks-01.md`. No tracked/index/Git writes, inference, model tests, scoring, fitting or descendants. Only ignored review artifacts were written. Current canonical Git/coding/validation/critic instruction owners apply.

Observed checkout: primary `feat/dev-testing`, HEAD `62781a840a81f75f390d92682b6e7f8644342142`, index clean,41 tracked dirty files plus pre-existing untracked work and new AU3 files. The inspection used current Git diff/status and `implementation/fuzzer-data-01/head-projection-01/projection-proof.json`. That proof correctly identifies generator/trainer/service as blocked for a verbatim AU3-only patch against HEAD. Its safe partial projection is syntax evidence, not a complete executable feature.

## Recommended boundary

Use a prerequisite compatibility commit followed by the already owned AU3 additions, or one scoped combined commit with the same path/hunk boundary. Preserve whole existing fuzzer interfaces where their composed guards/evidence/APIs are intertwined; do not invent replacement behavior solely to make a smaller Git diff. This is the smallest defensible coherent interface boundary found without such a rewrite, not a claim that every legacy policy branch is needed for normal AU3 or has new runtime-performance validation.

`git-dependencies-01.json` is the machine-readable path/hunk manifest. It records actual working SHA256 and HEAD blob identities,18 whole existing source files, one conditional pure contract helper, a precise shared-contract hunk projection,14 companion test files and pinned ignored fixtures. No in-progress seven-file AU3 controller work was pinned or reviewed here. Use the author's owned-file registry for AU3 catalogs/new modules/tests/docs and safe projections; this note identifies additional prerequisites, not another ownership claim over those files.

The18 whole compatibility sources are:

- Fuzzer existing interfaces: `services/privoke-fuzzer/src/config.py`, `fuzzer_service.py`, `prompt_generation/generator.py`, `training/trainer.py`, `runtime_client.py`, `training/evidence.py`, `training/parameter_updates.py`.
- Prepared-source helpers: `prompt_generation/taxonomy_coverage.py`, `anchor_rehearsal.py`, `benign_coverage.py`, `train_window.py` under the same fuzzer source root.
- Evidence/dispatch helpers: `training/full_adam_evidence.py`, `sensitive_retention_evidence.py`, `window_cycle.py`, `window_evidence.py` under that source root.
- Shared pure contracts: `shared/python/privoke_model/full_adam.py`, `sensitive_retention.py`, `window_training.py`.

Why these travel together: service eagerly imports taxonomy/anchor/benign and `training_policy_expectations`; even the normal path resolves sensitive-retention/window constants. `full_adam.expectations` delegates to window and retention before returning empty for ordinary AU3. Existing `_train`/trainer signatures forward the snapshot/policy arguments, compact audits and expanded evidence mapping. The config's `batch_training_config(...,training_scope=...)` API and rate validation are absent from HEAD. Runtime-client optional policy arguments and attempt/evidence functions must remain matched if preserving these current interfaces. Source publication helpers reference the corresponding full/window evidence APIs. These dependencies are concrete imports/API edges, not a reason to include native optimizer/model implementations.

## Exact shared hunk projection

For `shared/python/privoke_model/contextual_training.py`, use the zero-context Git diff recorded verbatim by hunk header in the JSON. Include hunks whose old start lines are **8,18,21,23,30,55,74,83,85,86,87**; exclude starts **31,33,40,44,92,106,124,131,150,155,228,246**. These identifiers bind HEAD62781a8/current captured file, not a future shifted revision.

Included blocks are the pure admission/diagnostic/backtracking constants and objective contract, `training_loss_contract`, parsing/header/diagnostic helpers, optimizer/policy validation hooks, and the output-name helper used by existing fuzzer evidence. Excluded blocks change native query trainable names/inventories, `prepare_task_query_artifact`, and architecture-admission checks in preparers. Do not stage the whole shared file.

Conditional transitive helper: `shared/python/privoke_model/readout.py` is needed if retaining the verbatim `contextual_output_trainable_names` dependency used by existing `training/evidence.persist_backtracking_admission`. Its `QUERY_NAMES/query_readout` references must resolve even though normal AU3 does not take that opt-in branch. Root prefers this pure contract dependency to a new evidence implementation. Treat it only as compatibility support: **do not include** `artifact.py`/`__init__.py` query exports, query migrations, Tiny readout/encoder implementation or Go query admission. The existing HEAD artifact validator continues to reject the new task-query architecture. If root omits this helper, it must reproject and review the dependent evidence/helper hunk; a missing import is not an acceptable smaller commit.

## Explicit exclusions

Leave existing dirty `extension/client-runtime/**` model/query/optimizer/runtime changes, model baseline generator, `services/model-streaming-service/**` Go artifact/training changes and their new tests out. Leave `shared/python/privoke_model/artifact.py` and `__init__.py` query changes, updater's separate window-publication hook, CLI window flags, unrelated offline-study sources/tests and historical preparation commands out. They are not prerequisites for the new audience sampler/default semantic HEADS/FULL path. Including optional contract/evidence dispatch does not claim physical execution of those unrelated policies.

Docs: stage only the AU3 blocks/links and owned new audience document using the safe doc projection, not the460-line historical dirty fuzzer document or unrelated paper/README changes. Existing CLI default8 is incompatible with AU3's minimum32 unless the caller supplies an explicit count; it is outside the automatic requester path, whose maintained default is32. Keep AU3 usage explicit about32 rather than dragging the unrelated CLI window feature into this commit.

## Required validation of the actual proposed tree

Current dirty-tree36 local passes do **not** prove this subset. Root must create a managed isolated worktree at62781a8 after constructing the scoped patch, apply only the proposed prerequisite/AU3 patches there, and own cleanup. Do not execute an ad hoc backup/projection directory as substitute evidence. Run from that worktree with the maintained host executable at primary `evaluation/.venv-v3-study/Scripts/python.exe`; use explicit worktree test paths and worktree-first source/PYTHONPATH. Confirm imported `fuzzer_service`, `audience_coverage`, `privoke_model.contextual_training` and helper modules resolve inside the worktree, never silently to primary dirty files.

Only copy or point necessary ignored fixture bytes with the hashes recorded in the JSON: PH3 TRAIN rehearsal release, approved TRAIN retention bank, three baseline artifact-JSON fixtures and original config/vocabulary files. These are fixture/config checks, not model forwards. Fresh catalogs/new runtime data come from the proposed committed files. Do not copy unrelated source, protected final payloads or whole model trees. If another fixture is missing, name and pin that exact requirement before adding it.

Host commands below assume current directory is the root-owned proposed worktree and an absolute maintained host Python path. These commands are **planned, not run by this review**:

1. Repeat the affected AU311 and tracked partition15/underlying8 plus V3 `evaluation.tests.test_pretrained_v3.ScheduleTests`2 in that actual tree. This repeat is required because the source projection changed, not a reassurance rerun of unchanged primary bytes.
2. `-m unittest discover -s shared/python/tests -p test_contextual_training.py`, then patterns `test_sum_margin_contract.py`, `test_sensitive_retention.py`, `test_window_training.py`. These are artifact/policy/manufactured-reference mechanics without model forwards.
3. `-m unittest discover -s services/privoke-fuzzer/tests -p test_taxonomy_coverage.py`, then patterns `test_anchor_rehearsal.py`, `test_benign_coverage.py`, `test_training_policy.py`, `test_sum_margin_policy.py`, `test_sensitive_retention.py`, `test_train_window.py`, `test_underlying_learning_rate.py`, `test_dual_runtime_contract.py`, `test_runtime_client.py`. These target the imported snapshot helpers, real policy/header/receipt/metadata validators, source fingerprints and stubbed semantic RPC contracts. Do not run broad model-quality suites or infer live training from these fixtures.
4. Compile/import the selected Python files and run `git diff --check`/scoped staged-patch checks at root. Verify AU3 `load_release`, source closure/metadata limits, real automatic request resolution and explicit legacy schedule imports with worktree paths. Regenerate/rebind any affected release/source evidence after legitimate projected bytes differ; do not overwrite old failed/accepted evidence.

If a focused test depends on excluded query/model/Go behavior, first determine whether the test itself is outside this AU3 compatibility boundary. Do not add the excluded feature automatically to make an unrelated assertion green. Required normal-path import/API failures or declared compatibility regressions must be repaired/reviewed, not waived. An unavailable fixture/check is unverified rather than passed.

The later actual automatic normal HEADS/FULL and experimental V3 physical pilots remain mandatory task evidence, separately coordinated by root on isolated stores. This commit plan does not authorize promotion, model changes or fresh scoring.

## Historical evidence

Closed PH3/EN3 records continue to identify their retained dirty working-tree source bytes; new scoped commits do not retroactively turn those into HEAD-only studies. Preserve their hashes/source copies. AU3 must capture its own final actual integrated source closure after legitimate changes. A projected-tree mechanics PASS and a retained current working-tree run are distinct evidence scopes and must be reported honestly.
