# PH3-POSTFIT-REVIEW-R1

Status: ready for root review. **Independent post-fit artifact verdict: accepted; no material findings.** Root received explicit acceptance after the actual tensor/checkpoint checks and may freeze the six-model registry and authorize the fresh comparison. Date: 2026-10-13 Australia/Sydney.

Exact objective: “Can you then train V3s heads for privacy? This can be a lengthy training session. Once this is done run a fresh eval comparing them with V1”. Scope: actual selected/terminal export bytes/tensors, checkpoint choice, retained corrective proofs, work/selection/stopping and frozen source. No inference, fresh evaluation payload/features, fitting, test reruns, Docker or source/Git changes; only this ignored record was written.

## Checks and observed result

Read-only host reconciliation used `evaluation/.venv-v3-study/Scripts/python.exe -u`, exit0,2.52seconds. It loaded persisted checkpoints with `weights_only=True` and all six actual safetensors files with `safe_open(..., framework='np')`. It independently hashed assets/tensors, compared actual arrays to chosen checkpoint heads, replayed epoch metadata and checked retained audit/correction commitments. No model forward path was invoked.

- All six manifest/model/config/vocabulary/evidence hashes match their immutable export indexes. ORIGINAL parent/source/config/vocabulary/architecture/parameter-count identities are unchanged and scope is HEADS. Actual inventories exactly match manifests; every tensor is finite float32.
- All71/39/199 encoder tensors for efficient/balanced/quality, including embeddings, every block and pooler, match the independently pinned ORIGINAL inventory. Exactly six tensors change in each export: sensitivity/visibility/category weights and biases. Frozen proof hashes/counts/changed sets agree with actual serialized tensors.
- Selected head arrays equal persisted `best_heads` and the actual selected epoch's checkpoint `heads`; terminal arrays equal the terminal checkpoint `heads`. All three original selected partial exports retain all15 prior asset hashes exactly. No retraining, selection amendment or threshold change occurred.
- All92 epoch records/checkpoint blob hashes reconcile. Independent strict-min-delta replay matches each selected flag, best loss/epoch and stale counter; full-epoch work is98 optimizer steps and6240 exposures, with complete finite gradient/loss traces. No fit continues past its allowed stop once minimum30 is met.
- All three unchanged training audits report passed and bind the actual selected/terminal manifests. Retained finalizer and audit commands all exited0. Corrective proofs bind the accepted correction, acceptance hash, output-index hash, unchanged partial bytes, exact checkpoint heads and eight validation-row reload checks. Each kind's retained task logits have maximum difference0 and exact packed/named/confidence/action equality.
- The159-file original source closure remains `f2a46c0095aba3346154480df25a18024dd02cdb39bf0b2e9e8e244291f8a297`; protocol remains `230ec5a5f6f2330e3076523e0a8b30e682f76bc87f3d4a72ea2bdd4c36a833f6`. Finalizer/test/correction bindings remain those accepted in `export-finalizer-review.md`. Root correction acceptance hashes to `840ba4364f4d2571b2f387ace0040321fd3ecd115baaccbc02c42b2139bc8cfd`.

## Work and selection

| Tier | Completed epochs | Selected epoch | Steps | Repeated TRAIN exposures | Terminal stale epochs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Efficient | 32 | 12 | 3136 | 199680 | 20 |
| Balanced | 30 | 7 | 2940 | 187200 | 23 |
| Quality | 30 | 4 | 2940 | 187200 | 26 |

All stop by validation patience under the declared minimum30/maximum200 policy. Total9016 steps and574080 row exposures are repeated training work across tiers, not that many unique examples. Validation-selected exports precede terminal epochs by design; neither is selected using fresh evaluation.

## Actual immutable artifacts

| Tier/kind | Manifest SHA256 | Model blob SHA256 |
| --- | --- | --- |
| Efficient selected | `630a319ef482a1cc82e7c1122fe36d8e13503d681cbfc402838deedc09a4070c` | `dd2d2d12fc171041b530a67d0d54ce0b9354254999ed1a2bede32c5792d6886d` |
| Efficient terminal | `3c23bd783d66d35e28dccaf9efd6eb070190c326f0567e806e11563dbc7dbd0f` | `1a6737eb1eb1425be2bab8d0503bed13c30f585657844f949207b071fd52d629` |
| Balanced selected | `5dfea2eb4ace6f3bc29ffed08e23bd138e7c7fce74a05d27d022260f4525c2d0` | `eaf06b9c483efd9ef5a45c9a3d228c6920b17632a7ca41aae4b147931ef98f71` |
| Balanced terminal | `98c74393b36f95b6831cb4a877c2fafa8b7ef068ed4985fd15fd63fedd7c1247` | `250f1827bcb7bd1c36edbf33531ac8cf80866431d5dc5583d586d18545998808` |
| Quality selected | `dc656b2fca3e5debd541645842c8ddd4591bf7bb97a9abf84b7d36294b61e177` | `2f976894fabacb091cf450f71afdf0ba525836abc755296057f6a15cb7d2b4a4` |
| Quality terminal | `b9e45509204157bd969e8aa51fa9d091a58f3bc33421d4c8a92dca7bbdab25f7` | `fc6e1d025818b707a8ccff8d6634c0be669719136e55408f74af86a7de114d40` |

All models live under `models/experiments/privacy_heads_v3_20261013/exports/<tier>/<kind>/`. Related evidence paths below are under `evaluation/results/privacy_heads_v3_20261013/`:

| Tier | Training audit SHA256 (`audit/<tier>.json`) | Corrective export proof SHA256 (`corrections/exports/<tier>.json`) |
| --- | --- | --- |
| Efficient | `994537e932f36aacfdccfc416b7183bbca56201ab1223fafad83467b9bd1a86a` | `7351c9f51db08ad30c54e6ea5815770de574d508c4db3e7533ef5ef0fe65bc12` |
| Balanced | `123cfdfd3af60e33b1f863c533c24436cda19d528a849d55a3740cdd155bcdd4` | `b6ab826e91a62791b0468d6d43888d21057877c6c09087dab8f906f460795666` |
| Quality | `dec608754d1ad60404033996f2c2bbfedae185c4fdbae08bc375ac8c61357171` | `1f62f7776bdd09518e908f76d502f96dfa12cafc6151bd63263acc146dd65d37` |

Index hashes (`exports/<tier>.json`) are efficient `2f72db1ab89644736e83f94652ec6a69e1d012f61e915e12d2eaf5386f285373`, balanced `e14b95d34cb5b7c9841bb9caa34e0a56b95c4265986892b1f2d0cccd425b59ba`, quality `de5e1ee6c3d487b93505db643724c0a1021a21356a8b6098d636d897f415bb7c`.

## Handoff

The trained selected exports are ready for the predeclared comparison with immutable V1 tiers. Model-quality conclusions remain pending the fresh six-model semantic-only evaluation and raw-response audit; this record establishes completed fitting/artifact identity, not superiority or promotion. Preserve terminal exports, checkpoints, failed original-export records and separately bound corrective finalization evidence.

All previously loaded critic/leaf/debugging/research/data-analysis/coordination/validation/coding/Git owners and repository semantic-only/host-Python instructions remain applicable, with no gaps. No new external literature/BibTeX work. Reads and owned writes stopped with this record; no owned process/service/worktree or Git changes remain. Root records final acceptance and evaluation authorization.
