# AU3-GIT-INTEGRATION-01 — isolated proposed-tree validation

Status: focused proposed-tree checks pass; ready for root review. No commit or push performed. Actual automatic/v3 network pilot, fitting and FRESH scoring remain separate pending work.

Exact user objective: “Go ahead and improve the audience training data according to your priorities and integrate this into the automatic fuzzer training pipeline for better case coverage for random training, fine tune all three v3 tiers again, and compare them against the current checkpoints on a fresh test set. Keep the originals and document the epochs for each component.” Required existing changes were subsequently explicitly authorized after review.

Worktree: `D:/Git Worktrees/audience-v3-integration/Privoke-Research-Project`, branch `feat/au3-integration`, base `62781a840a81f75f390d92682b6e7f8644342142`. Root owns acceptance, publication and eventual worktree cleanup.

The exact staged proposal contains 51 authorized paths: the admitted AU3 data/automatic-fuzzer feature, 18 whole existing prerequisite interfaces, the conditional pure readout contract helper, the exact selected contextual-training contract hunks, and companion tests. Task-query model/artifact behavior, native model changes, Go changes and the seven new AU3 fit-controller files are excluded. The primary index remains empty. The worktree has no remaining unstaged tracked changes or nonignored untracked files; copied fixtures and generated clients are ignored.

- Proposed Git tree: `358962ad9a71fdf6c4ecc94c92461bc6ed51f0c3`.
- Full staged patch: [proposed-tree.patch](proposed-tree.patch), SHA256 `a85dbbd85606cbddf0eac4dc63061af13e5caed91415c249cdc11dadbc356052`.
- Full source/index inventory and command evidence: [proposed-tree-review.json](proposed-tree-review.json), SHA256 `ff38c1727d0050c49bc627b21a11e3861cdf28d43c46b904d82e7369b26bb540`.
- Exact staged stat: [proposed-tree.stat](proposed-tree.stat). Staged whitespace check passes; all 41 candidate Python files compile. Index content equals tested working content after CRLF/LF normalization only; per-path raw/index hashes and blobs are retained.

Host validation used the existing primary `.venv-v3-study/Scripts/python.exe`, explicit worktree-first `PYTHONPATH`, worktree cwd and worktree-owned temporary storage. Maintained `evaluation/setup-host.py` generated clients without installing packages. The source-path check asserted that loaded service, audience sampler and shared contracts come from this worktree, and loaded the admitted AU3 runtime release. No real model inference, fitting, new RPC or scoring ran.

121 distinct scoped test methods passed across 18 suites, plus the source-path/load check and a direct replacement pinned-TRAIN rejection assertion:

| Suite | Passed methods |
|---|---:|
| AU3 data | 11 |
| Partition | 15 |
| Underlying cycle | 8 |
| BC01 schedule | 2 |
| Shared contextual contract | 12 |
| Shared sum-margin / retention / window | 3 / 7 / 4 |
| Fuzzer anchor / benign / taxonomy | 7 / 6 / 10 |
| Fuzzer train-window / runtime-client | 7 / 4 |
| Fuzzer policy / sum-margin / underlying-rate | 8 / 3 / 5 |
| Fuzzer retention / dual-runtime | 4 / 5 |

Three exact root-approved exclusions are explicit, not passing results: shared `test_controlled_policy_preparation_preserves_model_and_binds_provenance` requires an excluded offline preparation CLI; taxonomy `test_preparation_checks_opaque_memberships_and_requires_pinned_inputs` requires another excluded offline CLI; dual-runtime `test_query_output_inventory_requires_all_three_queries_and_identity` exercises the excluded task-query model feature. The taxonomy runtime `prepare_release` rejection for invalid historical TRAIN bytes was independently retained as a direct replacement assertion. No actual runtime failure was excluded.

The first selected-hunk projection failed compilation because zero-context patch placement used shifted new coordinates. [projection-position-repair.json](projection-position-repair.json) retains failed and repaired hashes; the corrected projection reconstructs the same approved hunks using original HEAD coordinates, with no behavioral addition. Subsequent import/compile checks passed.

Three legacy-only fixture setups initially inherited the new AU3 normal default. Root authorized selecting `legacy_random_v1` explicitly in those tests; every assertion remains unchanged. Exactly those hunks were applied to primary and worktree `test_training_policy.py`, `test_sum_margin_policy.py`, and `test_underlying_learning_rate.py`. Full before/after pins and the small patch are retained in [legacy-fixture-corrections.json](legacy-fixture-corrections.json) and [legacy-fixture-only.patch](legacy-fixture-only.patch). Production defaults and exclusivity checks were unchanged. Passing AU3 `test_production_default_and_explicit_legacy_source` separately verifies normal AU3 default, explicit legacy dataset auto-resolution, and rejection of a conflicting forced audience configuration.

Initial missing BC01 fixture failures and a same-named shared/fuzzer test module collision are retained in phase-specific logs. Only four additional root-approved BC01 INPUTS were copied after full-hash verification; [expanded-fixtures-01.json](expanded-fixtures-01.json) records exact paths and pins, alongside the original 11 fixture pins in [materialization.json](materialization.json). The corrected fuzzer-retention command asserts the imported test module path. Failed attempts are preserved; successful unaffected suites were not repeated.

This is proposed-tree mechanics evidence, not live pipeline or model-quality acceptance. Root can review the exact staged patch/tree before authorizing a scoped commit.
