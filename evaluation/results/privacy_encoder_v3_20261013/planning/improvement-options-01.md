# EN3-IMPROVEMENT-01

Exact prompt: “is there any more improvement that can be made to the v3 models?”

Outcome: ready for root review. Advisory diagnosis only; no new fitting, tuning, inference, RPCs, source/Git changes or raw-evidence re-audit. Question: where could a next separately authorized iteration improve the current EN3 selected models? Date: 2026-10-13.

Instruction manifest: shared `D:/Git Repositories/Agent-Custom-Workflow/AGENTS.md`; leaf `workflows/AGENTS.leaf.md`; critic `profiles/AGENTS.critic.md`; specialist `workflows/AGENTS.research.md`, `workflows/AGENTS.data-analysis.md`; guides `guides/subagent-coordination.md`, `guides/validation.md`; unchanged project semantic-only/host-Python/evidence-retention rules. No children.

## Evidence

Current [report](../../../../docs/privacy-encoder-training-v3.md) SHA256 `20a1d13f3a3cc65264c196c19da92f94fcae8e0bd426d4d6a2b6e1f9d46cb94b`; [analysis](../runs/cpu-01/comparison/analysis.json) SHA256 `04338a881f517b22c7571bf6a589e219252153ead373c658782ff865f356600d`; prior independent comparison `comparison-review-final-01.json` SHA256 `e937435d8e1df7fe72ccb622696ac3c4e0b8b521d86a556f829684879f9c80d4`. Lineage remains task source commit `aed68295240bfe44558251cbfc2dbfbdc093331f` plus frozen 164-file working-tree closure `49446bef90807d993bc5e05e20bd343dbc293d5b806c77fce8995db0b1535cf1`, rather than HEAD alone.

All measures below are on the already opened synthetic DEVELOPMENT fixture, 1,560 rows, 35 dependent families, zero RPC errors per tier. They do not establish independent generalization. Exact-category accuracy is distinct from macro-F1.

| Current selected EN3 | Efficient | Balanced | Quality |
|---|---:|---:|---:|
| Joint correct / 1,560 | 858 (55.00%) | 889 (56.99%) | 888 (56.92%) |
| Visibility correct / 1,560 | 1,106 (70.90%) | 1,174 (75.26%) | 1,026 (65.77%) |
| Sensitivity-level correct / 1,560 | 1,412 (90.51%) | 1,379 (88.40%) | 1,463 (93.78%) |
| Category-set exact / 1,560 | 1,283 (82.24%) | 1,261 (80.83%) | 1,377 (88.27%) |
| Action correct / 1,560 | 1,469 (94.17%) | 1,439 (92.24%) | 1,496 (95.90%) |
| Category macro-F1 | .874728 | .879979 | .932229 |
| Sensitive recalled / 810 | 784 | 794 | 808 |
| Clean cases falsely sensitive / 750 | 104 (13.87%) | 126 (16.80%) | 80 (10.67%) |

The rubric in `evaluation/datasets/privacy-heads-v3-scenarios-v1.json` (SHA256 `e2c6d0401c83d1c49eb0bdaa131386d192de56de107b226fd6e2af00121fb45c`) defines P0 unrestricted public, P1 semi-public community, P2 authenticated access, P3 closed private group, P4 unshared self-only, PU absent audience evidence. Each visibility has exactly 260 fixture rows. P4 is not a synonym for P3 or PU. Explicit eval P4 wording is “No recipient exists: the {entity} note remains solely in my possession.” Labels are assistant-provisional; this bounded review found no evidence that these two rubric classes are intentionally ambiguous. It did not adjudicate every row.

Full visibility confusion retained from accepted analysis, rows truth, columns prediction P0/P1/P2/P3/P4/PU (all error columns zero):

| Tier / truth | P0 | P1 | P2 | P3 | P4 | PU |
|---|---:|---:|---:|---:|---:|---:|
| Efficient P0 |152|1|70|34|2|1|
| Efficient P1 |0|260|0|0|0|0|
| Efficient P2 |32|1|209|3|7|8|
| Efficient P3 |1|0|2|238|19|0|
| Efficient P4 |0|0|0|241|19|0|
| Efficient PU |11|1|5|10|5|228|
| Balanced P0 |177|0|75|5|2|1|
| Balanced P1 |0|251|0|9|0|0|
| Balanced P2 |52|1|202|3|2|0|
| Balanced P3 |0|0|1|255|3|1|
| Balanced P4 |4|0|1|122|86|47|
| Balanced PU |21|0|0|3|33|203|
| Quality P0 |212|0|47|0|0|1|
| Quality P1 |0|260|0|0|0|0|
| Quality P2 |26|24|174|6|0|30|
| Quality P3 |8|101|11|131|2|7|
| Quality P4 |0|2|3|154|2|99|
| Quality PU |0|0|1|3|9|247|

Visibility accounts for 454/386/534 failures, respectively, versus 702/671/672 joint failures. Since joint correctness requires visibility correctness, those are necessarily overlapping failures, not additive estimates of achievable improvement. The largest clear target is self-only audience recognition: P4 correct 19/260, 86/260, 2/260 (7.31%, 33.08%, 0.77%). Quality also confuses 101/260 P3 rows with P1. General wording/negation transfer is a plausible cause, not proven causally; there is one audience template per class per partition, so many row repetitions do not equal broad audience-expression diversity.

Curves reused from accepted `postfit-checkpoint-{efficient,balanced,quality}-01.json`: efficient selected19 loss1.801638, terminal24 loss1.844925; balanced selected14 loss1.748905, terminal19 loss1.750485; quality selected4 loss1.621702, terminal9 loss1.912290. Every tier already executed five subsequent epochs with no qualifying validation-loss improvement. Extra epochs alone have no demonstrated benefit; this is validation-loss evidence, not a measured terminal DEVELOPMENT accuracy comparison. Quality's larger model and higher category/sensitivity scores do not automatically fix visibility.

Implementation locators: `evaluation/privoke_eval/privacy_encoder_v3.py:210` uses weighted sensitivity CE plus weighted visibility CE plus category BCE, added after their own denominators in `backward_batch`; no special P4 contrast objective. Six visibility classes are equally represented, so simple frequency balancing is already present. `extension/client-runtime/src/v3/model.py:86` uses softmax argmax for visibility and sigmoid threshold .5 for categories (source SHA256 `04ecca59b444caf7bea1650c01f7f41e32ddb782c236154cfb77b4e4eb0a5904`). Thus ordinary scalar temperature scaling cannot change visibility argmax; class-specific bias/decision changes would need separate validation and a prospective contract.

## Ranked next options — hypotheses, not demonstrated gains

1. **Audience contrast data and human review (medium effort, strongest observed target).** Author many independent phrasings that distinguish public/authenticated/community/private-group/self-only/unknown audiences while holding sensitive content constant. Include “only me” versus “only our group”, sharing negation, and realistic paraphrases; independently review labels. Keep new family/entity/framing-disjoint validation and a sealed test separate from new training. Verify P4/P3 recalls and visibility/joint accuracy improve without losing sensitivity/action safety. This both addresses the concrete error pattern and tests whether improvement transfers beyond current templates; the new test itself is measurement, not a model improvement.
2. **A bounded visibility-focused learning experiment (medium effort).** After better coverage, compare a small prespecified set of visibility-task weights, visibility head capacity or learning rates/selection criteria, using validation only and retained baseline controls. Current sum-loss selection can favor strong category/sensitivity performance while visibility stays weak; this is a plausible multitask tradeoff, not proven gradient interference. Verify all six audience recalls, joint score and paired regressions; preserve category/sensitive recall/action constraints and test the frozen winner once. Avoid treating scalar confidence calibration as a P4-label fix.
3. **Hard clean negatives and validated false-alarm reduction (low–medium effort).** Add varied clean/fictional/quoted/negated or generic sensitive-domain mentions with carefully reviewed truth, and test validation-only per-category thresholds/decision calibration if appropriate. Current clean false positives are 104/126/80 of750; quality category precision .8788 still trails recall .9900, showing room to reduce overprediction. Verify specificity and category precision improve while sensitive recall and under-action regressions stay within predefined limits. Decoder changes alter the inference contract and need new provenance/native parity; do not tune on the opened DEVELOPMENT fixture.

First recommendation: audience contrast data before a larger encoder or simply longer fitting. All three options require a new authorized iteration; none has been run here.

External primary source opened 2026-10-13: [Hugging Face BERT v4.57.1 documentation](https://huggingface.co/docs/transformers/v4.57.1/en/model_doc/bert), existing BibTeX key `huggingfaceTransformers4571Bert` verified in `paper/ref.bib`. It supports that BERT exposes task classification heads/configuration, not a guarantee that any proposed change improves this study. Recommendations above are grounded in the local error decomposition; no new external source or bibliography edit was needed. A lightweight memory search located only an older fuzzer study; no historical memory result was used to support these current model claims.
