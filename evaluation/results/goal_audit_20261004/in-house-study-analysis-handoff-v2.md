# In-house study analysis handoff v2

## Source and changed files

- Branch: `codex/in-house-study-analysis`; corrective commit: `745495ed7ce6ba33a820d1fa49e36999bece8f15`; parent `51f51ffff7c9d9665cf6b95dc8b9a3f24868d71b`; original assigned base `b9f14c91c1293936b13e6c6f018e574b7bb76211`.
- Changed only `evaluation/privoke_eval/in_house_study_analysis.py` and `evaluation/tests/test_in_house_study_analysis.py`.
- Current source SHA-256 (raw and canonical LF are equal): analysis `8134aaf978d00a60c90117f6ab24bf996a75104bf9ee9d30a701c9af092dbbae`; tests `f8853fcad3af63eeb437b8cc84c0fe0a3edd01cf9b653008efbf7eb3a1e7d1e2`.
- Frozen requirements read: `docs/in-house-transformer-study-plan.md` (plan LF SHA-256 `2dcaa5f98e3f8075bc11c7a2025b7e6e853a860819b9123f8fd319851b3dacbd`) and `paper/research/clean-augmentation-protocol.md` (protocol LF SHA-256 `3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf`). No plan/protocol source changed.

## Corrections

- Gate-zero trace validation now uses the effective request `decision_threshold == 0.0` and `predicted_label == PRESENT` even at probability zero; model threshold is separately required finite in `[0,1]` and held constant within each checkpoint.
- Mixed-label connected components are accepted while exact row/group/truth joins and positive/negative represented-component floors remain enforced. Endpoint bootstrap continues to sample full component multiplicities and explicitly reports mixed-label component counts.
- Action/permission consistency enforces `allowed == (action != BLOCK)`; sensitivity/category detection remains independent of action. Layer checks require requested layers to complete except the exact regex-BLOCK shortcut, and the regex+NER-only counterfactual must mark semantic as `not_requested` with the documented reason.
- Added public pure barrier `verify_selected_live_validation(original_collection, frozen_selection, live_collection)`. It recomputes the entire eight-arm selection and digest, validates all selected checkpoint identities/thresholds and exact ordered validation joins, checks live trace identity/probability/model-threshold/effective-threshold/label plus zero errors, unchanged regex/NER, semantic trace binding, and exact projected-vs-live classification/action/allowed/masked/evidence summaries. It returns `test_authorized: false` and no retention decision.

The verifier accepts a preauthenticated live collection shaped as `{schema_version, control_binding_sha256, arms:[{arm,status,error_count,epoch,threshold,identity,rows:[{row_id_sha256,group_id_sha256,truth,gate,outcome}]}]}`. The `gate` record uses producer-shaped `APPLIED`/`NOT_RUN`, requested model ID, loaded identity or null, probability, model threshold, decision threshold, predicted label, and semantic-results digest. NOT_RUN is permitted only for the fixed regex-BLOCK shortcut.

## Validation and boundaries

- `python -B -m unittest discover -s evaluation/tests -p test_in_house_study_analysis.py -v`: **16 passed** (Python 3.13.2, NumPy 2.4.1).
- AST parsing: passed. `git diff --check`: passed. Worktree clean at the corrective commit.
- Tests cover probability 0 at gate-zero; fabricated ABSENT rejection; mixed validation and endpoint components with both class floors; WARN/BLOCK permission consistency; malformed layer skips; public selected-live success; regex-shortcut parity; and threshold, identity, probability, outcome, error-count, row-join, label, and frozen-selection tampering.
- No Docker, real-data/model execution, external evidence authentication, fixture access, or test scoring was performed. This is a pure structural helper: consumers still must authenticate raw receipts/artifacts and provide trustworthy summaries. Root owns independent review and integrated Linux Docker validation.
