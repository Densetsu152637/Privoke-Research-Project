# AU3-TRAIN-RESULTS-01

Status: ready for root review; bounded PASS for all three completed AU3 fits, selected/terminal exports and actual cross-version native evidence. No blocking finding remains for postfit artifact admission. Root alone accepts this review and issues postfit/test gates. FRESH has not been opened or scored by this reviewer.

Reviewer /root/au3_training_review; immediate manager and acceptance owner /root; critic, no children. Workspace D:/Git Repositories/Privoke-Research-Project, branch feat/dev-testing. Source revisions are pinned by cpu-02 protocol and retained source bytes; later root commits did not change the audited bytes. No tracked/source/environment/Git changes, model construction/invocation, inference, fits or tests were performed. Checkpoint dictionaries and safetensors were read directly for evidence/array checks.

## Immutable review records

These files are finalized and will not be changed after this handoff. Each retains the exact successful host audit command, exit status, actual histories, source/parent preservation result, checkpoint/export/raw-native inventory and coverage limits.

| Tier | Review record | SHA256 |
|---|---|---|
| efficient | planning/training-results-review-01-efficient.json | c0aace28a84b07284a5aab008bbe6675e49f99249bab12e4805a6369171e4b8a |
| balanced | planning/training-results-review-01-balanced.json | d263a353a73a80e97352dd369579a0c245347fc2965d8db503a280760a223715 |
| quality | planning/training-results-review-01-quality.json | ba74be614ffc75b303b1205808c27dd3cb6072b900650773d2db4d1f34a56f31 |

Efficient and balanced files retain their originally handed-off hashes. Quality and this combined report are new final files. Any future amendment must use a new versioned filename; these pins must never be overwritten.

## Actual fit results and selection

Protocol evaluation/results/audience_v3_20261013/runs/cpu-02/protocol.json SHA256 ba7f39909edeb404b233df8a9ae5871d43ade43a4ac62a11a66640c830afc71d. Integrated175-file source closure d5230944e2fc2f747d70e5a26cfbfccd603ec6636c35ecdd50d6ba307e321f47. Data release07 SHA25641cfd9e476f3d0a17c2a4997efab2afbb6b044c5fbd55217b0614525a2571fe0, TRAIN9360 and NEW VAL1560. Data validation used TRAIN/VAL only; test descriptor/commitment remains sealed.

| Tier | New completed epochs | New selected epoch | Best NEW VAL objective | Updates | TRAIN exposures | Fit invocation seconds |
|---|---:|---:|---:|---:|---:|---:|
| efficient | 16 | 11 | 1.193356916308403 | 2352 | 149760 | 579.641 |
| balanced | 11 | 6 | 0.7234435230493546 | 1617 | 102960 | 535.328 |
| quality | 9 | 4 | 0.5084240213036537 | 1323 | 84240 | 1974.188 |
| total actual new work | 36 | — | — | 5292 | 336960 | 3089.157 |

Invocation timing is recorded fit wall time, not throughput, controlled comparative latency or total end-to-end task time. No model-quality claim follows from the selected validation objectives.

Independently replayed every new epoch record's strict improvement rule loss<best-1e-4, best epoch/loss/stale state, finite147 batch-loss/norm records, group gradient/change sets, updates/exposures and schedule. Each fit stops at the first eligible patience5 boundary: efficient16 after selected11, balanced11 after selected6, quality9 after selected4. No earlier eligible stop was passed. Minimum5 applies to completed stopping, not the selected epoch: quality selected4 is valid because selection requires a trained epoch>=1 and training continued through9. Baseline reference is ineligible. Maximum30, warmup147 and maximum4410 schedule remain prospective unchanged policy limits, not completed work counts.

Actual fixed policy is full encoder/pooler/heads, float32 deterministic CPU4, seed42, dropout.1, AdamW encoder/poolerLR2e-5 and headsLR1e-4, effective64/micro16, global logical-batch denominators and clipping1. TRAIN9360 yields147 updates including tail16 per epoch. AdamW's unstepped epoch0 group lr defaults to2e-5, including head groups; head base_lr remains1e-4 and set_update_lr installs the distinct scheduled head rate before the first actual step. The review checks post-step rates against the policy and does not mistake constructor defaults for actual update learning rates.

## Checkpoints and export binding

All39 new retained boundaries (17efficient,12balanced,10quality, including each epoch0) were hashed through actual epoch/audit inventories. Accepted controller audits cover complete schemas, AdamW moments/group bindings, CPU RNG restoration and every boundary. Independent direct checkpoint inspection covers epoch0/selected/terminal for each tier: efficient0/11/16, balanced0/6/11, quality0/4/9. Historical EN3's52 completed checkpoints were not re-audited.

At these9 inspected boundaries, model array counts are77/45/205 by tier; epoch0 optimizer state is empty and selected/terminal contain a complete77/45/205 state set. Independently checked identity, completed step/exposure counters, full parameter-name/ID coverage, scheduled group rates, finite float32 AdamW moment shapes/steps and CPU-only complete RNG restore/round-trip. Epoch0 arrays equal the independently pinned CURRENT initial assets; selected/terminal checkpoint arrays equal the corresponding safetensors arrays exactly. Actual epoch record dictionaries equal checkpoint records at inspected trained boundaries. No new model was instantiated to establish this.

| Tier | Actual training-audit SHA256 |
|---|---|
| efficient | fe73426cbb1c2d73702498f5a53a9815c09fc40cd3948dac9b01052d431368fc |
| balanced | 5beef7ef69b84406bc1e9bc4daa868051bdb8e9d69c1ccad96c42ca0c340cc4b |
| quality | f2e27f6275508ee57228d9246e02f7094e630dd7b836032821172f8d7017b0c9 |

All six native manifests bind the expected CURRENT parent, independent ORIGINAL, full_encoder scope, new evidence, fit summary, checkpoint/kind/epoch and component ancestry. Every artifact asset hash matches its manifest; selected and terminal remain separate exports.

| Tier | Selected manifest SHA256 | Terminal manifest SHA256 |
|---|---|---|
| efficient | 1f45a21bd7bd0c931dad215f823008193e7af7359bc68527c1f5dd4e7fbbeffd | 26bc5b2185f241c8c26ea2330456df1d700198aa169c10de3ce1c56e66528e85 |
| balanced | 99b36171056bb0398584a0b0556d9d7ff2640d0acac4b124a126327451a80589 | 37cf5427df669480cfd3f9ca1a2e1a36629adfdb635b20d48efc151cf7461a96 |
| quality | bb17d355fe1ad13c7052e922fb6de607d82cdafb1f4440fee1a47f35d42caf39 | 2a05a787f66e93cba160eefc255bc6754b4f1f29bb5668b0ccd4d0eb11d8b237 |

## Actual native cross-version evidence

Independently read all12 persisted raw capture files, verify their pins, artifact/native identities and exact NEW VAL16 sample IDs/text hashes/order, and compare each actual2.12.0+cu130 CPU reference with actual2.11.0+cpu native capture. Both environments attest CPU4/deterministictrue; ancillary package versions agree. Complete finite task logits meet atol1e-5/rtol1e-4; every packed/named classification/action agrees exactly and confidence differs by at most.001. Raw protobuf requests explicitly select[4] with empty hints/no presence gate; actual responses execute sole[4] and match registered native/request identities. Actual capture results reproduce retained native verification JSON exactly.

| Tier | Selected max absolute logit difference | Terminal max absolute logit difference | Discrete/action |
|---|---:|---:|---|
| efficient | 9.5367431640625e-7 | 9.5367431640625e-7 | exact |
| balanced | 9.5367431640625e-7 | 1.9073486328125e-6 | exact |
| quality | 9.5367431640625e-7 | 9.5367431640625e-7 | exact |

These are six actual artifact pairs×16 paired VAL rows. Same-environment reload evidence is separately pinned and is not substituted for the actual cross-version raw forward evidence. Reviewer reran only numeric/wire comparison of retained captures, never a model forward or native server.

## Component ancestry and preservation

| Tier | Inherited selected encoder/pooler | Inherited selected heads | New selected / completed | Cumulative selected encoder/pooler | Cumulative selected heads | Earlier EN3 completed work |
|---|---:|---:|---|---:|---:|---:|
| efficient | 19 | 31 | 11 / 16 | 30 | 42 | 24 |
| balanced | 14 | 21 | 6 / 11 | 20 | 27 | 19 |
| quality | 4 | 8 | 4 / 9 | 8 | 12 | 9 |

All new completed epochs apply to encoder, pooler and heads. Earlier completed work24/19/9 is separate from selected ancestry19/14/4. Prior PH3 selected head-only ancestry12/7/4 is already included in inherited selected heads31/21/8. Official upstream linguistic pretraining epoch counts remain unknown.

Before each stage and after all fits, retained CURRENT initial copies and independent ORIGINAL copies match their pinned native assets and the live historical source paths. The audit never changes those model trees, pilot candidates, old source/protocol evidence or current study weights. Preparation/probe/prefit acceptance identities/hashes and external evidence files match cpu-02 bindings. Source closure and retained source bytes match current executable sources.

## Validation scope, limitations and next owner

Each independent command ran on host evaluation/.venv-v3-encoder/Scripts/python.exe -B -, with Torch threads1 for read-only tensor comparisons to avoid competing with the active fit. No Docker driver, old study rerun, model construction/forward, fit, test invocation or FRESH loader was used. Successful audit result chunks: efficient890025 (exit0,5.890s), balanced e5c9fa (exit0,6.922s), quality9dd0d2 (exit0,7.054s). Exact commands/results/inventories are in the immutable tier JSONs. Early efficient audit-script syntax/path and unstepped epoch0-LR assumptions were corrected against actual source/data; these were reviewer check-construction failures, not altered fit evidence or workload retries.

This is a bounded independent artifact audit, not an independently recomputed training trajectory. All new boundary hashes/history are checked; complete deep checkpoint parsing is independently sampled at epoch0/selected/terminal, supplemented by the now-reviewed actual controller's every-boundary audit. Actual gradient computation is evidenced by retained finite/group work records and changed arrays, not rerun by this critic. No isolated data-causal, deployment, safety, model-selection superiority or fresh-quality result is asserted.

Instruction basis: unchanged canonical D:/Git Repositories/Agent-Custom-Workflow shared policy, leaf, critic, data-analysis/research and coordination/validation/coding/git guides remain loaded from prior full reads; repository semantic-only, host-Python and immutable-evidence rules apply. No new owner gap. Earlier memory is context/discovery only; numerical conclusions above use current actual retained evidence.

Root's next action is acceptance of these finalized all-tier artifacts and creation of the postfit registry/test-opening gates under the fixed protocol. All six CURRENT-before/AU3-after selected checkpoints still require new semantic-only accuracy runs on the sealed FRESH set, followed by independent raw/count/numerical review. No fresh score may drive refitting/selection. This reviewer owns no process/worktree/resource; writes stop after the finalized report and tier records.
