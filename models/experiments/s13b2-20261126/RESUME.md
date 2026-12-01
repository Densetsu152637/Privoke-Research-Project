# 13b-2 resume (paused 26 Nov 2026 at the user's request)

The exact resume steps are in the 13b-2 agent's stop report, summarised here.
Run them from F:\Git-Worktrees\Privoke-Research-Project\wt-s13b2 after the cross-session hardware check.

1. `evaluation\e2e_evasion.py lock acquire --stage 13b-2`
2. `docker compose -p privoke-s13b-e2e -f docker-compose.prod.yml -f evaluation/compose.localhost.yml -f "<M>/evaluation/results/s13b/stack/compose.release.yml" -f "<M>/evaluation/results/s13b/stack/compose.name.yml" up -d --wait --wait-timeout 240 model-streaming-service`, then `e2e_evasion.py stack`
3. `start "" /affinity FFF /b /wait <M>\evaluation\.venv\Scripts\python.exe evaluation\e2e_evasion.py run --run-set <M>\evaluation\results\s13b\run\run_set.jsonl --out <M>\evaluation\results\s13b\run --runtime-python <M>\extension\client-runtime\.venv\Scripts\python.exe --lock-held --runtime-env OMP_NUM_THREADS=6 --runtime-env MKL_NUM_THREADS=6 --runtime-env PRIVOKE_CLOUD_TARGET=127.0.0.1:50051`
   - Chrome skips its 1,860 done rows. Edge has not started. Firefox is not_run (version 134, minimum 142).
4. Detector arm with `.venv-v1-v3-pipeline`, with `--release-dir <M>\models\standard-releases --generated <wt>\extension\client-runtime\generated`, and OMP and MKL set to 6 threads.
5. `e2e_evasion_report.py --build ...`, then `s13b_finalise.py` (in this folder), then `--check`, commit, `compose down` on privoke-s13b-e2e only, and `lock release`.

Session 1 ran 23:08:34–23:18:53Z on 25 Nov, killed at the user's request. It wrote no run_meta.json, and the record must say so.
Here `<M>` is `D:\Git Repositories\Privoke-Research-Project`.

## Workflow updates (30 Nov 2026)

- Hardware check: ask only the sessions that are working right now (confirm each with list_sessions). Idle sessions count as no.
- Build output: any build stays inside its worktree, in a directory Git ignores. Before building Rust in wt-s13b2, add `rust/target-docker/` to `.gitignore`.
- CI: push the integrated revision once per stage. Check for an in-flight run before pushing.
