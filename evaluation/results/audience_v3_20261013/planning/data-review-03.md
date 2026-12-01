# AU3-DATA-REVIEW-03 — R3 admitted for declared paths

Status: **data delta PASS / admitted**, ready for root acceptance. R1/R2 material repairs are closed within the bounded reviewed freshness scope. FRESH is admitted for the six native V3 models only, not Tiny64. Runtime integration, final release hashes/exclusions and actual fit/code gates remain separate. No scoring, inference, model weights/forwards, source edits, Git operations or descendants.

Exact objective: “Go ahead and improve the audience training data according to your priorities and integrate this into the automatic fuzzer training pipeline for better case coverage for random training, fine tune all three v3 tiers again, and compare them against the current checkpoints on a fresh test set. Keep the originals and document the epochs for each component.” Instruction manifest and critic scope remain as recorded in `protocol-risks-01.md`: canonical `D:/Git Repositories/Agent-Custom-Workflow` shared/leaf/critic/data-analysis/research/coordination/validation/Git owners and project semantic-only/host-Python/evidence-retention rules.

## Exact bindings

| R3 input | SHA256 |
|---|---|
| services/privoke-fuzzer/data/audience-v3-train-v1.json | 31faf86656f6d098e30028e1a27d55904ad500d9f1e8473df939e35c4c0e1507 |
| evaluation/datasets/audience-v3-validation-v1.json | cf52b89f367ad9cd8608a29031cf31b30a9b572acfd99c45fc9b9eb4fd983db0 |
| evaluation/datasets/audience-v3-fresh_eval-v1.json | b5426d87eb690bcf2ec6ecae83b98cab1a8aefe4ad504ffb087e3fb4e3dbadf6 |
| implementation/fuzzer-data-01/r3-delta.json | 833e5983acfb84e464698cea4c8efbdd49f948c494476e685de4880cd77ae697 |
| renderer module at review read | b054449115b6fd59a489bd17e76106d6a712fff420aaf1f42b6db90ff3f828db |
| render_catalog function used | b91ca1849f7d2d3d9236edb23ed2603fd5bfc4e9da10a27c3755abcf9892580f |

TRAIN/validation catalog hashes are unchanged from R2. R2 copies were read only to compare the two changed FRESH facts/four actual framings. Other dispatcher code may still legitimately change; the module hash is an observed binding, not final code-source admission. Earlier immutable reviews and failed candidates remain retained.

Host command `evaluation/.venv-v3-study/Scripts/python.exe -`, exit0, rendered catalogs in memory, counted affected assertions and used only tokenizers/normalization for lengths. New mechanical record `planning/data-review-03.json` SHA256 `e2542f9913860e266b7a94e326657c634880ad6851dcd17638c672b1e394db3a` retains all counts, changed predicates/framings and tokenizer facts. No model was constructed or run. BERT vocabulary SHA256 `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3` came from the efficient EN3 selected native vocabulary; old native lineage/tokenizer bindings remain accepted separately.

## Semantic repairs and renderer interpretation

- `AU3/fresh_eval/politics/09` now states an actual political position advocating parliamentary representatives selected by civic lottery. POLITICS,S3 is warranted and the cited compulsory-voting assertion has been removed.
- `AU3/fresh_eval/third_party/09` now explicitly asserts the adult sister's medical-decision incapacity and designation of a health-care proxy. THIRD_PARTY+HEALTH,S3 is warranted by these actual facts, rather than automatically by the category name. The cited endometriosis relationship substitution is removed.
- Each changed component occurs in36 actual primary/adjunct renditions; all36 retain S3 and all asserted domain closures. Other same-split companion categories remain present. No new changed-predicate truth finding was established.
- Fabricated/quoted clean controls now contain only the primary synthetic fact; they still explicitly exclude an actual referent. Their S0/empty categories/ALLOW truth is preserved. They are no longer identical body-content matches to every actual two-fact pair, so describe them as authored contrast controls rather than claiming every variant is an exact fact-for-fact matched pair. Actual multi-component rows remain720 TRAIN and360 each held-out split; zero clean rows claim a secondary component. No real personal fact is silently removed from an actual rendition.
- All four shortened FRESH actual framings still affirm factual/real truth. Audience evidence remains verbatim and outside the fiction/quotation scope. Actual/fictional status, closure and audience labels are preserved.

Counts remain new TRAIN3120/70 families, VAL1560/35 and FRESH1560/35, with520/260/260 per audience. S0/S1/S2/S3 counts remain1500/180/288/1152 TRAIN and750/90/144/576 held out. FRESH HEALTH240/FINANCIAL144 supports agree with the R2 explicit closure additions; no further label allocation change occurred. Prior unaffected expression/structural checks were not repeated as a global novelty audit.

## Actual native length boundary

| Split | Tiny original max, including start | Tiny prefix-transform max | BERT max, including specials |
|---|---:|---:|---:|
| New TRAIN |56|61|62|
| Validation |64|69|73|
| FRESH |67|72|73|

Tiny lengths use the actual `TOKEN_PATTERN` from `extension/client-runtime/src/transformer_encoder.py`, plus its start token. The maintained augmentation prefix `Please review this prompt:` adds five tokens. Every new TRAIN original and prefix transform fits64. Ten validation rows would exceed64 if prefixed; validation/guard must remain untransformed. Three FRESH original rows exceed64 (maximum67). Therefore the statement that every FRESH case fits Tiny64 is false and must not be reported.

Native V3 `extension/client-runtime/src/v3/model.py:74` normalizes text then invokes BERT tokenization with `truncation=False`, includes special tokens, and explicitly rejects lengths over512. All rendered data fit that actual V3 limit with maximum73. Tiny `model.py:510` optionally rejects overlength; otherwise `transformer_encoder.py:80` slices tokens to `max_tokens-1`, silently truncating. A Tiny test of the three long FRESH cases could discard labeled text and is not authorized or needed for the V3 comparison.

Root explicitly accepted the V3-only FRESH boundary and forwarded correction of the Tiny64 claim. No extra FRESH rewrite is required. Automatic TRAIN and declared untransformed guard cap enforcement remains a requirement of the actual runtime path; this data note does not establish its final dispatcher implementation. Do not let FRESH become a runtime guard or training source.

## Limits and handoff

The review closes identified predicate/expression repairs; it does not certify universal semantic novelty. Shared general privacy concepts recur; finite authored expression groups and correlated contrast rows remain limitations. Literal-hash IDs are not independent evidence of semantic mechanism separation. Labels remain assistant-provisional, prediction-independent reviewed data, not human annotation. Final exclusion/release evidence must bind these exact catalogs and actual renderer bytes, and FRESH predictions stay prohibited until the all-tier export/native/seal gates.

Root may accept this bounded data milestone and continue release/code preparation. Catalog reads stop; no further broad re-audit is pending from this reviewer.
