# Synthetic Linux harness design

## Scope

These Compose overlays run only two named evaluator test modules in the pinned CPU image. They do not read candidate datasets or results, publish partitions, invoke fitting, or contact the live catalog or RPC service. The four project Compose files and `-p privoke-research-project` stay ordered and unchanged; append exactly one overlay per run. `--pull never --no-deps` prevents an image pull and dependency startup. Each overlay resets the inherited build configuration, so no build configuration remains. The selected service remains `evaluation-tests`.

The overlays replace inherited test-container mounts. The named worktree's complete `evaluation` source tree, clean-augmentation rubric, model-refactor protocol, and public-negative helper are read-only. The exact new module, CLI, Compose fixture, and test files remain mounted read-only from their named worktrees; the publisher overlay also mounts the ROOT-corrected study-fit module read-only. Empty read-only tmpfs mounts hide baked datasets, results, artifacts, `/models`, and root home. A writable 512 MiB `/tmp` is the only scratch area. Publisher tests receive only `CHOWN` in addition to dropped capabilities because their synthetic filesystem handoff exercises ownership changes; compatibility tests receive no added capability.

The overlays use Compose `!reset` and `!override` tags so inherited build configuration and broad source/results mounts cannot silently merge back in. The mounted parent `evaluation` directory ensures nested bind targets exist when Docker creates mounts. Dataset, result, and artifact subdirectories are hidden by empty read-only tmpfs mounts. Verify both resolved models before execution and inspect mount/security details without exposing interpolated secrets.

## Commands

Run from `D:\Git Repositories\Privoke-Research-Project`. First resolve service names and inspect the selected service for one overlay:

```powershell
docker compose -p privoke-research-project -f docker-compose.yml -f evaluation/compose.tests.yml -f evaluation/compose.public-negatives.yml -f evaluation/compose.presence.yml -f evaluation/results/goal_audit_20261004/compose.publisher-synthetic-linux-v2.yml config --services
```

Then run publisher tests without pulling or starting dependencies:

```powershell
docker compose -p privoke-research-project -f docker-compose.yml -f evaluation/compose.tests.yml -f evaluation/compose.public-negatives.yml -f evaluation/compose.presence.yml -f evaluation/results/goal_audit_20261004/compose.publisher-synthetic-linux-v2.yml run --rm --no-deps -T --pull never evaluation-tests python -B -c "import sys,unittest; suite=unittest.defaultTestLoader.discover('/workspace/evaluation/tests',pattern='test_in_house_partition_publication.py'); result=unittest.TextTestRunner(verbosity=2).run(suite); sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)"
```

Use the same ordered files and flags with `compose.compatibility-synthetic-linux-v2.yml` and `test_in_house_live_compatibility.py` for the separate compatibility run. A successful test process with zero skips is the acceptance condition; record the actual exit code and output. Discovery omits `top_level_dir` because `evaluation/tests` has no `__init__.py` and these tests use direct test-module imports.

The compatibility service-resolution command is:

```powershell
docker compose -p privoke-research-project -f docker-compose.yml -f evaluation/compose.tests.yml -f evaluation/compose.public-negatives.yml -f evaluation/compose.presence.yml -f evaluation/results/goal_audit_20261004/compose.compatibility-synthetic-linux-v2.yml config --services
```

Its test command is:

```powershell
docker compose -p privoke-research-project -f docker-compose.yml -f evaluation/compose.tests.yml -f evaluation/compose.public-negatives.yml -f evaluation/compose.presence.yml -f evaluation/results/goal_audit_20261004/compose.compatibility-synthetic-linux-v2.yml run --rm --no-deps -T --pull never evaluation-tests python -B -c "import sys,unittest; suite=unittest.defaultTestLoader.discover('/workspace/evaluation/tests',pattern='test_in_house_live_compatibility.py'); result=unittest.TextTestRunner(verbosity=2).run(suite); sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)"
```

## Evidence boundary

Passing synthetic tests establish only that the named mechanisms behave on their synthetic fixtures in the pinned Linux test image. Publisher tests can exercise a synthetic partition handoff and cleanup path, while compatibility tests can exercise their synthetic reader/catalog adapters. They do not establish a successful publication of real partitions, a receipt from the real flat-file reader running as UID 65534, or live catalog/RPC execution. They provide no model-quality or benchmark evidence. Keep those later operations as separate gates with separately authenticated inputs and outputs.

This preparation did not inspect the still-changing worktree source or tests, resolve Compose with Docker, access private content, or run the containers. ROOT must freeze and verify exact source pins and inspect the actual resolved Compose model before launching either harness.
