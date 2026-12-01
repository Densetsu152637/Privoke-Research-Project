# In-house train-only study fitter source review v1

Verdict: **BLOCK**, four bounded source defects at frozen `8c15c02f148a2183106063e4b6fba4667047872f`, branch codex/in-house-study-fit, base `29a2301e9fbd7d4e7d407f1a20d93d3f7e113198`. Exacttip and clean checkout checked before and after testing. Full1149-line module,58-line CLI and260-line tests read with paginated follow-ups; source trainer/export, fixed order/budget, shared schema/f32/fingerprint and sparse vectorizer/export references inspected. Configured Specialist/high, balanced ceiling, immediate manager/root. No actual corpus, train/validation/test/final examples, Parquet, protected keys, private model artifacts, live service, Docker/network/Git/source mutation. Temporary-directory probes use synthetic rows/artifacts only.

## P1: public CLI derives imports from the parent of the checkout

`evaluation/fit-in-house-study-arm.py:14-18` sets EVALUATION=Path(__file__).resolve().parents[1], which is the repository root for this file, then ROOT=EVALUATION.parent. Shared/runtime/model source paths therefore target the checkout parent. The initial script sys.path already includes evaluation, allowing privoke_eval to load, but privoke_model fails without incidental PYTHONPATH or installed-package masking. Independently executed public --help via fresh subprocess with PYTHONPATH removed: exit1, missing privoke_model, no usage output. No training inputs were opened. Existing unit tests explicitly add all correct source paths, so do not exercise this boundary.

Smallest fix: EVALUATION=Path(__file__).resolve().parent (or parents[0]); ROOT=EVALUATION.parent. Add public subprocess import/--help check without environment-path assistance and verify imported files are the expected tree before any data.

## P1: output directory FD is not actually used and writes can escape its identity

`_FreshOutput:855-857` requires os.replace in os.supports_dir_fd. CPython's actual os.py capability construction registers HAVE_RENAMEAT as rename, not replace. Thus the conjunction disables FD-relative operations even where replace accepts src_dir_fd/dst_dir_fd. Windows host has no dir_fd support and the code also silently selects its pathname fallback. `_verify_dir:862-871` checks the directory before opening, but write_exclusive:879-885 reopens its pathname and has no post-write identity check. Ancestor identities/modes are not continuously bound by this fallback.

Independent actual-consumer synthetic probe: create private out in TemporaryDirectory, hook _verify_dir to perform its real check, rename out->original-out and create a fresh regular out directory, then execute the real write_exclusive. It returns the expected SHA; checkpoint appears in replacement out and not original-out. No symlink, production path, real data or permission emulation was used. This proves the actual fallback does not enforce the approved directory identity; a later manifest failure cannot undo an artifact written to the wrong location. Host probe is not presented as a Linux run; the Linux eligibility error is established by the CPython capability source and requires root's Linux regression.

Smallest fix: require the actual supported held-parent/output-dir-FD path for private operation; use the correct rename capability/API and fixed-name relative open/replace, verify directory/ancestor/file identities and private modes, and recheck after writes before reporting hashes/completion. Do not silently fall back to path reopening on unsupported platforms; enforce a separately reviewed Windows ACL implementation or fail closed for actual private outputs. Add actual output-writer rename/replacement/symlink tests on Linux and ensure failure cleanup never writes outside the held private directory.

## P2: final export can exceed the two-hour cap and still declare complete

`run_fit:1019` and `_train_scratch_arm:689` check the deadline before output/parity callbacks. Scratch save_checkpoint:1065-1107 can perform serialization, writes/fsync, JSON validation and Torch/NumPy parity after that check; neither callback completion nor final complete commit1118-1126 checks elapsed time. S1 has the same gap after1022. A slow final export is outside the frozen fitting-plus-export wall budget but can leave a complete manifest.

Independent actual public run_fit control-flow probe: use the test's synthetic7832-row five-field training view and external hashes, return a real valid artifact from the48-row synthetic S1 mechanics seam in place of the public training body, perform actual serialization/shared validation/fsync writes, and advance a mocked monotonic clock from0 to7201 during write_exclusive. Actual run_fit returns statuscomplete/checkpoint_count1. No7832-row fit occurred; this is a deadline-control test with only the training body replaced, not a numerical fit or resource feasibility claim.

Smallest fix: deadline checks after each export/parity/write callback, after S1 reload and before complete commit; include final manifest export in the cap or leave completion contingent on external hard terminal-job receipt. Preserve already-written artifacts with failed/over-budget status, never select earlier checkpoints as rescue. Root's named-job hard watchdog remains independently necessary to bound blocking native solver/I/O calls.

## P2: parity compares raw Torch logits to clipped NumPy logits

`_check_scratch_export:583-589` computes expected_logit=np.clip(NumPylogit,-30,30), then compares it against trainer.logits, whose actual source in_house_presence_training.py:278-279 returns the raw affine logit. A legitimate saturated checkpoint is rejected despite identical encoder/head forward arithmetic.

Independent no-training synthetic probe: create the efficient paired trainer, set binary head weight0 and bias31 under no_grad, mark synthetic completed-step metadata490 solely to exercise export, and build a shared-validated float32 artifact in memory. Raw Torch and NumPy logits are31; runtime clipped logit is30. _check_scratch_export rejects. No file artifact publication or optimization was performed, and no real-fit occurrence is alleged.

Smallest fix: compare unclipped logits on both sides under the frozen2e-6 absolute/2e-5 relative bounds, then independently compare the actual clipped float32 runtime probabilities with equivalently transformed Torch results. Include saturated positive/negative, padding/Unicode/truncation and near-threshold vectors; keep exact tensor bytes/checksum/fingerprint/config outside numerical tolerance. No outcome-dependent tolerance relaxation.

## Source scope otherwise reviewed; remaining authority external

- Closed external expected-input SHA is checked before JSON; source inventory and import locations before training decode; train/view hashes before row parsing; explicit bool labels, exact7832 rows and3832-byte-prefix boundary/order/hash,4000 additions, IDs/text keys/group disjointness enforced. No val/test locator or reader in this module. Full allocation/review/protection truth and exact relationship of the train-only view to the full prepared manifest remain externally authenticated prerequisites, not proven by digest syntax.
- H/F use canonical paired initialization, fixed profile fingerprint, independent selected trainer/optimizer state; training_budget fixes490 complete batches including final8,5 epochs2450 steps39160 example presentations. Shared epoch permutations and CPU Adam.001/weight_decay.0001/globalclip1 are preserved in referenced mechanics. All five exports are required; incomplete checkpoint inventory fails. These source checks and existing mechanics are not a real public five-epoch training run.
- S1 fixes balanced C1, train-only vocabulary/IDF, class_weightbalanced/lbfgs/max_iter1000/tol1e-4/seed12102026, stored threshold0.5 and no convergence rescue. The real48-row synthetic private-seam unit runs and strict label/input tests passed. No full7832 public S1 fit or convergence/resource feasibility is claimed.
- Failed written checkpoints are retained in manifest ledger, sanitized failure strings omit raw exceptions/rows, manifest writes fsync/replace last. Artifact reload currently validates the captured serialized bytes in memory; root must independently bind actual persisted bytes and terminal/image/resource evidence before serving.
- trainer_contract source bundle inventories fixed helper sources/import __file__ locations; CLI/fitter code itself, runtime alias rebinding, actual image/CPU/core/memory enforcement and source-revision/image claims are outside this local digest's authentication. Root must separately pin/freeze CLI+fitter actual execution bytes and image/dependency closure; this helper must not be presented as semantic actor/code authenticity or data permission.

## Actual checks

`C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_study_fit.py -v`, with exact worktree evaluation/shared/runtime/models PYTHONPATH: **8PASS,0SKIP,0FAIL**,2.583s suite time. Tests are synthetic; this path injection intentionally differs from clean public CLI probe. Three source AST syntax checks PASS. Git diff --check PASS. Four independent probes: public CLI import fails as above; actual output replacement write returns false-success digest; actual public completion crosses mocked deadline; valid saturated synthetic checkpoint falsely fails parity. No dependency install, real fitting or unavailable-check substitution. Strict Linux/Docker/export/resource/source integration remains root-owned and unrun here.

Execution-design rawSHA fcef9bc780708b5775caf52f8a5ae402c666d7ba9455498b57861060e845bee0 and S1 decision rawSHA496e64acf532c2a94982d931b096923a31b7a65f8aaebc30f696cfbc72151852 independently verified. Frozen plan LF2dcaa5f98e3f8075bc11c7a2025b7e6e853a860819b9123f8fd319851b3dacbd remains authority; no quota/labels/seed/checkpoint/grid change requested.

| Reviewed new source | RAW SHA256 | Canonical LF SHA256 |
|---|---|---|
| evaluation/privoke_eval/in_house_study_fit.py | 2e06fd503a7bf6732213d27bc5080178e3d8fec655238e9732a84c3ba94d6e21 | 2e06fd503a7bf6732213d27bc5080178e3d8fec655238e9732a84c3ba94d6e21 |
| evaluation/fit-in-house-study-arm.py | 9e3de41eb73eaf80ea9a4ea35c7565d6783d6bf7232df384caeff125ca736c18 | 9e3de41eb73eaf80ea9a4ea35c7565d6783d6bf7232df384caeff125ca736c18 |
| evaluation/tests/test_in_house_study_fit.py | ff79ac1399be1ce2315fb7fdaf9d68964c9d4004b4624f1b63c72869b9c242c0 | ff79ac1399be1ce2315fb7fdaf9d68964c9d4004b4624f1b63c72869b9c242c0 |

Canonical LF replaces CRLF with LF only. Token telemetry unavailable. Writes stopped after this immutable failure receipt; root assigns corrections to the original author. No fitting/test access or deployment/default/90-90 claim is authorized by this review.
