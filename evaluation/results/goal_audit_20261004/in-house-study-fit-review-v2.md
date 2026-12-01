# Independent in-house fitter review V2

Verdict: **BLOCK** at immutable `d727c1b4e16df0cec2667443bc0e1c03899dc09d`, branch `codex/in-house-study-fit`, workspace `D:/Git Worktrees/dataset-expansion/Privoke-Research-Project`. Parent reviewed revision: `8c15c02f148a2183106063e4b6fba4667047872f`; base: `29a2301e9fbd7d4e7d407f1a20d93d3f7e113198`. HEAD and clean status were checked before and after the source review. Exactly the three owned source/test paths changed. The previous V1 receipt remains unchanged.

Reviewer: `/root/presence_critic`, immediate manager `/root`; configured gpt-6.1-sol Specialist/high, balanced/Specialist ceiling. No delegation, source edits, Git mutation, Docker, actual training, research rows, models, protected keys, Parquet, RPC, network, validation/test/final examples or catalogue access. Root owns integrated Linux validation and any actual execution authorization.

## Source commitments

All three source files are LF; raw and canonical LF SHA-256 are identical:

| Path relative to reviewed workspace | Raw / LF SHA-256 |
| --- | --- |
| `evaluation/privoke_eval/in_house_study_fit.py` | `714250febb1984766a5aeb32e40a9775c4eb6dd86a5812cbe54661d2a776c1b1` |
| `evaluation/fit-in-house-study-arm.py` | `3d0cc4a14ddf9ab00496db1f4d6aab4dca943fbc0ded454c11835b26d091dbe4` |
| `evaluation/tests/test_in_house_study_fit.py` | `a0acace8b005afcaeaf8267ed6d2f580d9341bdbcf23d27216f350e8c0878be8` |

Worker handoff read in full at the worker workspace: `evaluation/results/goal_audit_20261004/in-house-study-fit-handoff-v2.md`, supplied SHA `7e209aa2615f9231004759118dbbe83c8a987fa38db45f64d105aaff31ebf163`. Prior V1 receipt SHA: `a17626c5f798f4722320a2896994db8e311768c00480a8ed30be65da9c1351f1`.

Scope was the full three-file corrective diff, affected public execution, writer and parity consumers, the current complete test inventory, and the unchanged trainer/runtime/shared contracts needed to assess those changes. Applicable AGENTS/research/coding/git instructions and evaluation/training/plan references were read. Unchanged scientific quotas, initialization, optimizer, profile dimensions, labels, training-only input commitments and S1 specification were not re-audited as new experimental results.

## Material remaining findings

### P1: matching infinite raw logits pass export validation

`evaluation/privoke_eval/in_house_study_fit.py:583–598` compares raw logits with `math.isclose` before checking finiteness. `math.isclose(float('inf'), float('inf'))` is true; the error expression becomes NaN, and `max(previous_zero, NaN)` keeps the previous zero. Clipping subsequently produces a finite saturated probability. Thus the newly corrected raw-logit comparison accepts an unusable numerical result and reports zero raw-logit and probability error.

Independent synthetic actual-consumer probe, with no numerical optimization or file artifact:

1. Create the actual paired efficient trainers and retain the head-only trainer and unchanged seeded encoder.
2. Compute the actual NumPy encoder pooling of the empty synthetic panel row. Assign the finite float32 head weight `sign(pool) * float32(1e38)` reshaped to the existing scalar-head shape; set bias to zero.
3. Set successful-step metadata to 490 solely to construct the same synthetic epoch-1 export used by the existing saturation test. Construct the actual shared-validated artifact in memory with `_bundle('E-H')` commitments and the accepted plan pin.
4. Execute the actual `_check_scratch_export` over its four fixed synthetic strings. Both actual NumPy and actual Torch logits are non-finite on all four rows, although every parameter value is finite. Validation returns success and both reported error maxima are `0.0`.
5. Extract and execute the unchanged actual `StreamedScratchPresenceModel.predict_normalized_probability` function body against the same encoder/arrays, avoiding imports of unavailable serving dependencies. That actual method rejects all four rows at its mandatory finite-logit guard (`extension/client-runtime/src/LLM/privoke/scratch_presence_model.py:76`). No serving instance or model catalogue was created.

Aggregate probe result:

```json
{"finite_parameters":true,"numpy_nonfinite_rows":4,"torch_nonfinite_rows":4,"export_accepted":true,"runtime_actual_method_rejected_rows":4,"panel_rows":4,"reported_raw_logit_max_abs_error":0.0,"reported_runtime_probability_max_abs_error":0.0}
```

Runtime reference canonical LF SHA-256: `206384b795cf94dec3cd3962dd46251259f30c176d4461f8af8ab69e87f91f56`.

Smallest correction: require finite raw Torch and NumPy scalar/vector logits before `isclose`, error accounting or clipping, then retain the existing tolerances unchanged. Add the finite-parameter overflow regression using the actual trainer/export/parity consumer. A rejected export must remain pending/failed in the existing public-run ledger. Finite +31/-31 saturation must continue to pass. Do not reinterpret clipping as permission to accept infinite pre-clipped logits.

### P2: two mandatory Linux regression tests fail for test-lifecycle/contract reasons

At `evaluation/tests/test_in_house_study_fit.py:343–363`, `_run_schedule_only_arm` returns an output path from inside `TemporaryDirectory`; context exit deletes the directory before its caller can assert artifact existence at line 402. The artifact-retention assertion therefore fails independently of the relative artifact-path contract. Check the file/hash while the temporary directory is alive, or return already-verified count/hash evidence and preserve the intended failure-ledger assertion.

At line 559, the deadline test expects the internal string `Fixed two-hour`, but `run_fit` intentionally exposes the sanitized public error `Study fit failed in phase s1_train_only_fit (StudyFitError).` The test stops before its failure-manifest assertions. Assert the actual sanitized public exception, then inspect the failed manifest and retained validated checkpoint. Do not weaken production privacy to satisfy the test.

Root's frozen Linux stderr was read at `D:/Git Repositories/Privoke-Research-Project/evaluation/results/goal_audit_20261004/in-house-study-fit-tests-v2.stderr.log`: 19 total, 16 passed, 2 failed, 1 intentional unsupported-platform branch skip, 6.834 seconds. Root supplied terminal proof `in-house-study-fit-tests-terminal-v2.json`: container `bd11d0bbf52cfabd5113b40b50ffa5bd8fd7e22b86efe15c1bdbc9724d7247e0`, image prefix `2bf`, terminal exit 1, not OOM. This is root-operated evidence, not a reviewer Docker execution. The two failed tests must pass after correction before integrated readiness is claimed.

## Four V1 fixes and schedule scope

- **CLI path defect closed:** current CLI uses its own parent as `evaluation/` and that directory's parent as root. The actual subprocess test removes PYTHONPATH and PYTHONHOME, runs help from a temporary unrelated directory, and passes locally.
- **Path writer fallback closed in source:** `_private_output_supported` requires POSIX no-follow/dirfd operations and checks `os.rename`, not membership of `os.replace`. Unsupported Windows invocation rejects before output creation. The writer holds every ancestor and output descriptor, checks their pathname identities, uses only relative held-FD child writes/replacement, verifies private modes/inodes/content, and refuses changed entries. Root Linux reports the held-output/parent replacement, file mode/content/identity and symlink tests passing. Reviewer did not execute POSIX operations locally. No outside-write counterexample is established for the corrected held-FD path.
- **Deadline omission closed in source:** checks surround input verification, export serialization/writes/reload/parity/checkpoint commits and final manifest publication/file verification. A final completion write crossing the cap causes the public exception/failure rewrite. The root Linux test reaches this failure as expected but its obsolete regex prevents its subsequent evidence assertions; complete that regression after correcting the test.
- **Raw-vs-clipped mismatch closed for finite logits:** actual +31/-31/0 synthetic exports pass raw equality and separately clipped float32 probability equality with unchanged `atol=2e-6`, `rtol=2e-5`. Empty, Unicode, ragged padding and truncation remain in the panel. The P1 infinity boundary above remains open.

The public `run_fit`/`_train_scratch_arm` schedule test uses a test-only no-optimizer backend and the real input verification, batching/order, fixed checkpoint callbacks and output lifecycle. Root Linux reports this test passing: exactly 2450 step calls, 5 epochs/checkpoints, 490 batches/epoch, each last batch 8, 39160 total example presentations, actual epoch commitments. This meaningfully verifies schedule/orchestration, not numerical optimization, actual 7832-row research training, actual checkpoint forward/export parity or model quality. Public failure tests and real numerical export guards remain distinct.

## Independent local checks

Command: `C:/Python313/python.exe -B -m unittest discover -s <worker>/evaluation/tests -p test_in_house_study_fit.py`, with PYTHONPATH explicitly set to that worker's evaluation/shared/runtime/models roots.

Result: **19 total; 9 PASS, 10 POSIX-only SKIP, 0 FAIL**, 6.448 seconds. Python dependencies observed: NumPy `2.4.1`, Torch `2.12.0+cpu`. The host skips were not counted as Linux passes. The clean-CLI subprocess, closed-input tests, train-only small synthetic S1 helper, fixed budget helper and finite-saturation parity tests ran locally.

Three-file AST parsing and `git diff --check 8c15c02..d727c1b` passed. The independent actual NumPy/Torch finite-parameter overflow probe and extracted actual runtime finite-logit consumer exposed the P1 above. Warnings were captured; only aggregate results were emitted. No actual training data, model artifact files or serving operations were used.

The helper's source/image identities remain externally authenticated root claims. Local source checks and synthetic tests do not establish image authentication, allocation/protection/annotation truth, real-fit feasibility, validation/test authorization, performance, safety, default promotion or human/IEEE approval. Existing failed V1/V2 evidence must remain preserved. Actual token telemetry is unavailable; only root aggregates overall timing/usage.
