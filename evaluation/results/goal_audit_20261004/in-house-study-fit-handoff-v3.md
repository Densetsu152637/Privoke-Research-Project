# In-house study fitter correction handoff V3

Correction commit: `e5bed074a1c47f45e7308e7790bd745378a67aa5` on `codex/in-house-study-fit`, parent `d727c1b4e16df0cec2667443bc0e1c03899dc09d`.

This bounded correction addresses the three V2 findings without changing the fixed study schedule or data scope. Export parity now checks raw Torch and NumPy logit shape and finiteness before closeness, error accounting, or clipping. The synthetic actual-trainer test constructs finite float32 head parameters whose empty-prompt raw logit overflows and verifies rejection; the existing +31/-31/0 saturation controls still pass. The deadline test now asserts the sanitized public exception before inspecting the failed manifest and retained validated checkpoint. The schedule failure helper verifies artifact bytes and digest while its temporary directory still exists, preserving the pending-ledger check without returning a dead path.

## Source identities

Raw and canonical LF hashes match for all three files:

| Path | SHA-256 |
| --- | --- |
| `evaluation/privoke_eval/in_house_study_fit.py` | `937ec1fba907bd19a19edc211b6cb86d0fcaa81c4a63f1bf681c391b002bb596` |
| `evaluation/fit-in-house-study-arm.py` | `3d0cc4a14ddf9ab00496db1f4d6aab4dca943fbc0ded454c11835b26d091dbe4` |
| `evaluation/tests/test_in_house_study_fit.py` | `1fd91ef93415101627cdedb792ed3abc2e7201f97f0c36ccefd7e2e732b53a26` |

## Validation and limits

Focused host command: `python -B -m unittest discover -s evaluation/tests -p 'test_in_house_study_fit.py' -v`, with evaluation/shared/runtime/models on `PYTHONPATH`. Result: 20 tests, 10 passed and 10 skipped because this Windows host lacks the POSIX held-directory operations required by those cases; zero failures. `git diff --check` passed before commit and worktree is clean after commit. This does not validate the Linux-only deadline or temporary-output regressions locally. Root must rerun the focused suite in the Linux evaluator; no Docker, real data, fitting, model/RPC, or final-set work was performed here.

The prior V1/V2 evidence remains unchanged. Actual token telemetry is unavailable to this worker.
