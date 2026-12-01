# Independent in-house study fitter review V3

Verdict: CLEAR for the focused V2-to-V3 correction at frozen `e5bed074a1c47f45e7308e7790bd745378a67aa5`, parent `d727c1b4e16df0cec2667443bc0e1c03899dc09d`. No remaining blocker was found in these corrective changes. This is a bounded source/synthetic-validation verdict, not permission or evidence for an actual research fit, data access, model publication, or final-set use.

Reviewer: `/root/fixture_io_review`, immediate manager `/root`; configured gpt-6.1-sol Specialist/high, balanced/Specialist ceiling. Source checkout: `D:/Git Worktrees/dataset-expansion/Privoke-Research-Project`, branch `codex/in-house-study-fit`. Source/Git/Docker/actual data/model/key/fixture/final/network operations were not performed. Only this new ignored receipt is written.

## Reviewed identities and scope

The complete parent-to-tip diff changes only the fitter and tests (44 insertions, 4 deletions); CLI is unchanged. Existing shared/research/coding/Git/evaluation/training/fixed-plan context and the V2 review were retained. V3 handoff was read in full. Prior V2 receipt RAW SHA-256: `90d805c307de499684f62b7ebba1d6ee426c51700259328e08dcf312cd9a1a6d`; V3 handoff: `2940c6ecc1d6501b0a6ddee17771d2b37090a89db5d4f776a674737768ec9302`.

Independently verified source RAW SHA-256 and canonical CRLF-to-LF SHA-256 are identical for each file:

| File | RAW = LF SHA-256 |
| --- | --- |
| evaluation/privoke_eval/in_house_study_fit.py | 937ec1fba907bd19a19edc211b6cb86d0fcaa81c4a63f1bf681c391b002bb596 |
| evaluation/fit-in-house-study-arm.py | 3d0cc4a14ddf9ab00496db1f4d6aab4dca943fbc0ded454c11835b26d091dbe4 |
| evaluation/tests/test_in_house_study_fit.py | 1fd91ef93415101627cdedb792ed3abc2e7201f97f0c36ccefd7e2e732b53a26 |

Strict UTF-8 decoding and AST parsing passed for all three. Full-tip and clean worktree checks passed before/after review; `git diff --check` against the full parent passed. An initial read-only Python Git check used a backslash-form safe.directory value and was rejected for dubious ownership; subsequent explicit forward-slash per-command safe.directory checks passed, without configuration mutation.

## Decisive checks

1. `_check_scratch_export` (lines 539-624, new guards 579-595) rejects wrong raw Torch vector shape and non-finite values before closeness, error accounting, sigmoid clipping, or error maxima. Each reconstructed NumPy logit must have one element and be finite; scalar values are checked again before comparison. Existing raw/probability tolerances remain 2e-5/2e-6. The accepted finite saturation controls retain their prior behavior.
2. Eight independent in-memory synthetic probes used the genuine trainer/artifact/runtime path, without optimizer steps or artifact-file publication. Finite float32 head parameters with magnitude 1e38 produced a genuine overflowing Torch raw logit and were rejected. Supplying finite Torch logits exercised the independent genuine NumPy overflow guard and was rejected. Actual +31 and -31 finite head-bias exports passed with zero parity error. For each finite control, a malformed Torch shape and a malformed NumPy encoder output shape were independently rejected. These are actual numerical consumer checks, not merely patched `_check_scratch_export` return values; the NumPy-only and shape probes deliberately substitute the isolated upstream result to select that guard.
3. Public `run_fit` checkpoint ordering remains write -> pending ledger persistence -> reload/identity/parity -> validated checkpoint commitment. A failed export retains its on-disk artifact and pending ledger without a validated checkpoint. The corrected schedule helper verifies actual artifact bytes/SHA-256 before the TemporaryDirectory context closes. The corrected deadline regression first checks the sanitized public exception, then checks the failed manifest and retained validated checkpoint. Production deadline/held-FD behavior is unchanged by this correction.

Actual Windows host suite: `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_study_fit.py -v`, with evaluation/shared/runtime/models explicitly on PYTHONPATH and bytecode writing disabled: 20 cases, 10 PASS, 10 POSIX skips, zero failures, 6.184s. Windows skips are not Linux passes. Independent probes ran with NumPy 2.4.1 and Torch 2.12.0+cpu.

Root-owned actual Linux evidence was read directly, not rerun by this reviewer: 20 cases, 19 PASS, one intentional unsupported-platform branch skip, zero failures/errors, 6.997s. Container `54bd874d30facd20e43d575d5b01db0dd669f2bc6fc15ba81e76dcf179073e02` exited 0, not OOM, source revision matches the frozen tip, image `sha256:2bf32e1dd5ba86d33f69654191953eb4487118cb0ee62a0226beaa43fdbffd47`. Terminal receipt RAW SHA-256 `496c5d6c756845c8e3aa7228b2b2a519f21800c9b1203cca05339a137aafcc50`; stderr log RAW SHA-256 `1c8e5b131b45ca5b7a637b0965dd0a0a2115c46f20162ae39cf1de07cb56ba3f`. Paths: ROOT `evaluation/results/goal_audit_20261004/in-house-study-fit-tests-terminal-v3.json` and `in-house-study-fit-tests-v3.stderr.log`. The actual log confirms numerical overflow, deadline, retained pending artifacts, fixed schedule, held-directory/parent confinement, file identity/content/mode, and public CLI checks pass.

## Boundaries

The four defects already resolved in V2 (CLI imports, POSIX private publication, deadline coverage, raw-logit comparison before clipping) remain intact; this diff does not alter their implementation. Pending-artifact and deadline tests use the explicitly synthetic public schedule helper; they do not demonstrate optimizer quality or full research training. No actual train/source/private inputs, models, protected keys, or final set were read. This review does not authenticate a future operator's data/image/environment or waive its preflight gates. No broad fitter/security rewrite is proposed. Root retains integration and actual-operation authority.

Writes stop after this receipt. Actual reviewer token telemetry is unavailable; no usage estimate is substituted.
