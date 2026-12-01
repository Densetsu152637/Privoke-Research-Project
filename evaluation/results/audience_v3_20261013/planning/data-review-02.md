# AU3-DATA-REVIEW-02 — R2 delta

Status: **not admitted**, pending only the two concrete historical F2 repairs below. All reviewed R1 cited repairs otherwise pass. Root accepted the remaining findings and instructed reauthoring, not a weaker freshness claim. Catalog reads stop after this bounded reconciliation; no additional broad audit is proposed.

Exact objective: “Go ahead and improve the audience training data according to your priorities and integrate this into the automatic fuzzer training pipeline for better case coverage for random training, fine tune all three v3 tiers again, and compare them against the current checkpoints on a fresh test set. Keep the originals and document the epochs for each component.” Scope, critic ownership and current instruction manifest are unchanged from `protocol-risks-01.md`/`data-review-01.md`. No model scoring/inference, fitting, source edits, Git mutations or descendants.

## Bindings and decisive checks

| R2 catalog | SHA256 |
|---|---|
| services/privoke-fuzzer/data/audience-v3-train-v1.json | 31faf86656f6d098e30028e1a27d55904ad500d9f1e8473df939e35c4c0e1507 |
| evaluation/datasets/audience-v3-validation-v1.json | cf52b89f367ad9cd8608a29031cf31b30a9b572acfd99c45fc9b9eb4fd983db0 |
| evaluation/datasets/audience-v3-fresh_eval-v1.json | 62afb2c29c4142556421ab563aff160226efb71a23d057a7b3d6e2fb3dc60942 |

R1 preserved catalog copies were read from `implementation/fuzzer-data-01/failed-candidate-r1/<original-path>` and match the R1 hashes in the previous review. Delta ledger is at `implementation/fuzzer-data-01/r2-delta.json` (parent of the failed-candidate directory), SHA256 `d7ef8631938c52ebec84062c60c486a4bdb9ea2ba7576f0f0a178c2ffa946045`.

Host Python `evaluation/.venv-v3-study/Scripts/python.exe -`, exit0, independently compared actual R1/R2 fields and rendered R2 catalogs in memory. New `planning/data-review-02.json` SHA256 `b10531abfe29dca9a1774fbf4128f98dc4c3484908cc27c0fab403a81ff4f56e` retains all16 changed predicates,8 changed audience clauses, metadata/version changes and actual counts. Actual renderer function text hash used is `b91ca1849f7d2d3d9236edb23ed2603fd5bfc4e9da10a27c3755abcf9892580f`; this is a current data-render binding, not final source-code acceptance. No model imported or scored.

- Rows/families remain TRAIN3120/70, VAL1560/35, FRESH1560/35. Each visibility has520/260/260 rows and8/4/4 literal expression IDs. S0/S1/S2/S3 counts remain1500/180/288/1152 TRAIN and750/90/144/576 each held-out partition.
- Cross-split normalized full-text, literal-fact and entity intersections remain0. These structural checks do not prove semantic novelty.
- FRESH HEALTH support changes216→240 and FINANCIAL108→144 due explicit new medical-refusal/paid-service predicates and their within-split adjunct renditions; this is expected authored closure, not automatic RELIGION→HEALTH or SEXUAL→FINANCIAL. Other reported coverage is retained in the JSON.

## Repairs passed

R1 F1: disability pension was replaced by a monthly retirement-annuity payment; FINANCIAL,S2 now matches the actual nonmedical assertion. No lingering disability predicate is present in the changed family.

R1 F2 cited Taoist adherence, fluid orientation, macular diagnosis, address skeleton and child pickup were replaced with distinct explicit religious events/obligations, adult sexual behavior, Meniere diagnosis, precise coordinate pair and parental device permission. Validation religion/sexual assertion replacements are also explicit and coherent with S3/declared categories. The blood-transfusion refusal expressly asserts a personal health-related choice motivated by religious doctrine; HEALTH+RELIGION is supported. Paid sexual services expressly assert a financial transaction; FINANCIAL+SEXUAL is supported. The diagnosis of another adult explicitly warrants THIRD_PARTY+HEALTH; no universal enum implication is applied. No additional changed-predicate truth defect was established in this bounded delta review.

R1 F3: new P1 constructions describe open community joining, subscription to a neighbourhood discussion list, regular/casual readership and intended broad community recipients. The cited hobby-noun substitution defect is repaired. Actual community scope is explicit; these clauses do not falsely label self-only or an invited closed group. Shared general concepts and a small finite expression catalog remain declared limitations, not universal independence.

## Remaining F2 cases

1. `AU3/fresh_eval/third_party/09`: “my adult sister has been diagnosed with endometriosis” repeats the actual diagnosis in `PH3/train/identity/00` secondary “my adult colleague has endometriosis”; swapping relationship does not supply a new diagnosis mechanism.
2. `AU3/fresh_eval/politics/09`: “I oppose compulsory voting as my stated political belief” repeats the opposition in `PH3/train/third_party/04` secondary “I organise a political protest against compulsory voting”. The concrete policy-opposition assertion is already exposed, despite the new self-report wording.

These are within the already raised historical-lineage repair, not a demand for universal novelty. Default `assertion/<literal-hash>` coarse IDs do not independently certify semantic family separation. Root explicitly accepted replacing these two held-out assertions; preserve R2 and publish new exact catalog/data hashes. Then check only the two predicate/rationale/closure deltas, affected within-split adjunct renditions and rendered totals/hashes. Do not repeat unaffected global semantics or any model checks. No other material finding is currently pending from this bounded review.
