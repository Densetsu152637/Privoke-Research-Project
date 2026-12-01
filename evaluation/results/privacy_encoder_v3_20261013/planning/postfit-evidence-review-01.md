# EN3-POSTFIT-EVIDENCE-01

2026-10-13 Australia/Sydney. **Full postfit evidence gate PASS; ready for root acceptance.** All three actual fits, all six selected/terminal exports, old/native and new-environment reload proofs, and the narrow fitted cross-version supplement reconcile. No unresolved material artifact/provenance discrepancy remains. This accepts fitted identity/mechanics, not model improvement, a legacy guard pass or production promotion. Exact user objective: “can you now fine tune the encoders for each tier?”

Reviewer operations were read-only CPU safetensors/weights-only checkpoint loads, retained record/source/binding review and numerical reconstruction from retained logits. No model inference, retraining, DEVELOPMENT payload/predictions, source/Git mutation or process lifecycle operation was performed. Previously hashed `bed6...` source review and `f719...` prefit evidence remain unchanged.

## Actual stage work and completed checkpoint audit

| Tier | New completed / selected joint epochs | Completed / selected optimizer updates | Completed / selected TRAIN exposures | Best validation loss | Fit-loop seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| Efficient | 24 /19 | 2352 /1862 | 149760 /118560 | 1.801637977361679 | 496.546 |
| Balanced | 19 /14 | 1862 /1372 | 118560 /87360 | 1.7489050924777985 | 430.797 |
| Quality | 9 /4 | 882 /392 | 56160 /24960 | 1.621701791882515 | 685.734 |

All stop with `validation_patience`. Total executed work: **52 epochs,5096 updates,324480 repeated TRAIN exposures,1613.077 fit-loop seconds**. Each new epoch jointly updates encoder/pooler/heads on6240 TRAIN rows,98 logical updates; these are not new examples. Inherited PH3 selected head epochs12/7/4 remain a separate prior stage, whose encoder/pooler were frozen. Upstream linguistic-pretraining epochs/steps remain unknown. Fit-loop duration includes validation/checkpoint work inside the loop and excludes initial loading/baseline preparation, exports, native audits and later benchmark scoring.

Independent [postfit-checkpoint-audit-01.py](postfit-checkpoint-audit-01.py), SHA256 `4d1e7f364c5cd23a9f5aa2b1861ca0a466f4ba4e936d482b786e71a489791e0b`, audited each newly completed tier once, exit0 each time. It loaded/rehashed all52 actual full checkpoints and checked finite F32 models, optimizer parameter coverage/groups/Adam moments/actual step counters, all expected gradient/change groups, deterministic row permutations, absolute LR schedule, full RNG retention, strict>1e-4 trained-epoch selection/earliest tie and5..30/patience5 stopping. Every retained best-model array equals the actual selected epoch model; terminal state matches the latest immutable checkpoint. Validation losses were reconciled to actual retained records, not recomputed by prohibited model inference.

| Independent checkpoint record | SHA256 |
| --- | --- |
| `postfit-checkpoint-efficient-01.json` | `401f4fdcfc8a03eb6ddca1646a5571ce7e9534b77ce3d7caf0e297172df5c1bc` |
| `postfit-checkpoint-balanced-01.json` | `d4e4ba7f017b323602b17199b39f456050e29a3a5f6a960de5915949a8a13f79` |
| `postfit-checkpoint-quality-01.json` | `c650ef9521185340f78136b5739ff49a3a1f1d5061aada307f7ec81533aa63c1` |

## Actual six-export audit

[postfit-export-audit-01.py](postfit-export-audit-01.py), SHA256 `814338b8909fe8cba7fd3ff2247b8e4d3a3fc870c4bd43c493289672a1dd38f4`, exited0 and retained [postfit-export-audit-01.json](postfit-export-audit-01.json), SHA256 `e356f8b35f45c2bfc969e39a1109c9e216da1df54af097ff5b832022cb5fd868`. It reused the accepted52-epoch records and loaded only the actual selected/terminal checkpoint and export states needed for this gate.

All six full safetensors inventories independently match manifest byte hashes, native key sets/shapes/F32/finite arrays and native parameter counts4785044/9596180/17493780. Actual selected arrays equal persisted best/selected checkpoint arrays; terminal arrays equal terminal checkpoint arrays. All77/45/205 tensors change against the corresponding PH3 selected initial copies, including every encoder layer, embeddings, pooler and all six head tensors. Config/vocabulary and publisher ancestry stay unchanged. Scope is full_encoder, parent is the correct PH3 selected manifest, original is linguistic ORIGINAL. Export index/sidecar epoch/kind/policy/source/protocol/summary/checkpoint/blob identities all reconcile. Initial PH3 selected files and the pinned linguistic ORIGINAL assets are byte-identical to their immutable bindings.

| Tier | Selected manifest SHA256 | Terminal manifest SHA256 |
| --- | --- | --- |
| Efficient | `4850180c40710949c91e37f8bfad5787eb00a43992b419e23bfb8fd24e8c703e` | `aef438d7e3d6a27c34b122b4903f80d7f7217249374825159c8a09195023d107` |
| Balanced | `141dcd99e58becb0d1ee463da1bfdea9d31b92b1422b619777ee65be20954318` | `420ccdd847daee062267421daa34f951d21b6a463b52c816d07747ef2a30d562` |
| Quality | `1c5a962761b0699ac1bcf5b3753525819d7d4725e499f5a9f2eff295a06dccba` | `ab931425d6bad1e3d47084fd7b9f8d112c6c3c94b2a63e0f6ae2e950aa1d6ad0` |

All12 retained fit/export/old2.11 verification/new2.12 audit CLI operations have exit0 and empty stderr; actual log hashes, stdout payloads, commands and protocol/prefit identities reconcile. New training audits replay24/19/9 epochs and bind all three export indexes. The independent artifact record retains each command and every export/evidence/inventory hash.

## Native proof scope and closed cross-version gap

Original fitted `cpu-reload-parity.json` and old2.11/new2.12 verification outputs each prove exact checkpoint-reference versus serialized-reload values **within their own environment**, on the fixed first16 validation rows. They contain aggregate results rather than direct cross-version raw values; therefore this reviewer raised the narrow missing fitted cross-version numerical proof. The earlier scratch-probe TRAIN8+validation8 proofs could not substitute for new fitted assets.

Root authorized and retained a separate supplement outside the frozen execution closure, without rewriting fits, exports or original proofs:

- `implementation/fitted-native-01/check.py`: `70d7a2c809c69c04ebe6e69c48811069c5286806fe265c653e57d4fca2d01f9d`.
- `implementation/fitted-native-01/proof.json`: `52f9b6f23fb91292a43bdacac61e0598e5de38f5c197a15791c144abbd368e03`.
- `implementation/fitted-native-01/execution.json`: `35b0ff794a7037be58bcd2a3f74047651658a9b1dbafe10e1db6bd8da15b0151`.

The helper persists all six actual Torch2.12 CPU reference payloads and compares native Torch2.11 preflight/load outputs, then repeats native reload. Both processes use CPU,4 threads and deterministic mode. All six report **exact raw logits, packed/named classifications, confidence and actions,0 maximum cross-version logit difference**, and exact same-version native reload; both commands exit0. Both refer to VAL[:16], not TRAIN8+VAL8. This bounded sample establishes serialization/runtime parity, not model quality or universal numerical equivalence.

Independent [postfit-fitted-native-review-01.json](postfit-fitted-native-review-01.json), SHA256 `9fd1324c5a221fc1b7ba2ae95a91ee0aa8f634b9cb44a189f8c306fa558a0d5d`, binds all six raw references/assets/epochs/indexes/case IDs/text hashes/helper/protocol/source, checks finite16×4/6/10 logit dimensions and independently reconstructs named/packed/confidence outputs. Actual native equality relies on the inspected executed helper/proof; reviewer inference was not repeated. One reviewer arithmetic check initially assumed ordinal visibility bits and failed; it was corrected from the actual contract P0/P1/P2/P3/P4/PU bits4/8/12/16/20/28. No artifact defect was involved; recovery is retained in that record.

Standalone export verifiers honestly report16 threads/deterministicfalse. That is distinct from actual fits (protocol CPU4/deterministictrue) and the supplement/native serving preflight (CPU4/deterministictrue). Do not conflate these environments or describe the older aggregates alone as direct cross-version proof. The supplement closes that exact gap. Native publisher `backbone_sha256` remains ancestry; current adapted encoder identity is the manifest inventory/current blob.

## Provenance and next boundary

CPU protocol SHA256 `16d7074212d898555cd7d90662f2484bb8b48db15a27170f9ac68cd65abf6355`; root prefit acceptance `0f769e3b38962c36433b584be761b55db9775d526856619758e0d05ae30fc9c8`;164-file closure `49446bef90807d993bc5e05e20bd343dbc293d5b806c77fce8995db0b1535cf1`; source task commit `aed68295240bfe44558251cbfc2dbfbdc093331f`. All164 live/retained source hashes still match, including the159 frozen PH3 dependencies. Exact replay requires preserved working-tree source bytes; HEAD alone omits unrelated pre-existing dirty dependencies. The native capability closure has its separate narrower coverage.

Root may accept these exact artifacts and freeze the three selected models for the prospectively approved **reused DEVELOPMENT** before/after comparison. This review opened no DEVELOPMENT payload or scores. All fitted exports are fixed before any such access; imported PH3 controls remain immutable, and no evaluation-driven selection/refit is authorized. Training completion is established independently of whether subsequent scores improve. Root owns registry freeze, explicit/actual semantic[4] native RPC evaluation, final documentation, integration and cleanup.

Instruction manifest: inherited custom-workflow shared/leaf/critic/research/data-analysis/validation/coordination owners and project host-Python/semantic-only rules remain applied. Only new assigned ignored evidence was written. No further postfit artifact or source investigation is needed for this milestone.
