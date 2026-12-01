# AU3-DOCS-PLAN-01

Status: documentation integration plan only; no tracked edits, source changes, model calls or result claims. Revision inspected: `965005646a5874dde60232e5f3dd0d53e52eb786`. Assigned owner `/root/privacy_protocol_review`; root owns later writer assignment, review and publication. No children.

Exact user objective: “Go ahead and improve the audience training data according to your priorities and integrate this into the automatic fuzzer training pipeline for better case coverage for random training, fine tune all three v3 tiers again, and compare them against the current checkpoints on a fresh test set. Keep the originals and document the epochs for each component.”

## Exact proposed ownership: five paths

| Path | Minimal owned change |
|---|---|
| `docs/audience-v3-training.md` (NEW) | Canonical AU3 study report with exact request, current evidence status, intervention/method, actual component histories, final six-model paired results, provenance, reproduction and limitations. Retain negative/regressive results. |
| `docs/README.md` | One research-table row immediately after the existing full-encoder privacy fine-tuning row, linking the new AU3 report; do not alter the pre-existing iterative-Tiny row. |
| `evaluation/README.md` | One self-contained `## Audience coverage and fresh V3 continuation comparison` section adjacent to `## Full-encoder privacy fine-tuning`, before PH3. Link data guide/report, maintained AU3 host entrypoints, immutable run evidence and semantic-only/fresh-opening boundaries. After results are accepted, summarize actual epochs/results with denominators and link detailed tables. |
| `paper/main.tex` | One compact AU3 results subsection immediately after the existing EN3 subsection and before the next existing subsection; stable label `sec:audience_v3`. Include one concise method paragraph, one three-tier before/after table, one component-history paragraph/table as space permits, and a bounded tradeoff/limitations paragraph. Add one AU3-specific paragraph adjacent to the existing PH3/EN3 limitations around current lines 881–883. No rewrites of abstract, old results, taxonomy/policy prose or architecture. |
| `paper/ref.bib` | Append one repository record entry, key `privokeAU3Audience20261013`, author `Privoke Research Project`, year 2026, report title/path, run/protocol/data evidence locators and annotation/fresh-scope note. Verify key uniqueness at edit time. Reuse existing BERT/compact-model references only if their scientific claims are actually needed. No new external research is required. |

Existing `docs/audience-v3-data.md` already documents runtime sampling, provisional labels, caps, authoring separation and separate pilot/fit/comparison acceptances without asserting those stages are unrun. Its current wording remains valid: link it from the new report rather than adding a sixth owned file. `docs/services/fuzzer.md` has the committed AU3 integration block alongside unrelated current dirty changes; no further edit is needed for this report plan. Do not modify closed PH3/EN3 reports or their results.

## Dirty-boundary and projection protocol

The four shared report/index/bibliography files are dirty before AU3 documentation ownership. Current HEAD-relative changes are: docs index +1 line; evaluation README +20 lines; paper main +26/−1; bibliography +15. Preserve all of them, including the iterative-Tiny index row, experimental FULL/window paragraphs, existing paper policy/source claims and two advisory BibTeX entries. These are not AU3-owned changes merely because they are present in the working tree.

Before future tracked editing, capture actual raw before bytes/hashes for those four shared paths in the assigned ignored integration-evidence directory, with exact owned insertion anchors. Author directly in the authoritative files; no parallel draft/shadow tree. Build an owned before→after patch, reverse it in memory and prove byte-for-byte restoration of each captured pre-edit file. Build a separate HEAD-only projection containing only AU3 insertions for root staging; verify normalized text equals the intended owned result and report CRLF/LF normalization explicitly. Recheck staged paths and the exact staged delta. The new report is wholly owned. If any anchor or before hash has changed since this plan, recapture the current baseline rather than overwriting others' edits.

Planning checkpoint raw SHA256s:

| Path | SHA256 |
|---|---|
| `docs/README.md` | `424929b956eec79dc6cfbdc8dc9ee032f603ce197b67a20ebd50d42001491dc5` |
| `evaluation/README.md` | `c02bdbcc57a8f8a110d638d63a6933188dcfa32a24e26131cddad5095e4ca6bf` |
| `paper/main.tex` | `5127836b86c608011faf3c845b67a770dee8409144d1d4bb88c84aaab16ddc17` |
| `paper/ref.bib` | `7aa181075d5f384f966a98936a9b7631001e943a6072c193aa8e8fbc5472fdf1` |
| Existing data guide, read-only | `3602b476035fbce67b26a936af988806cb28c760674e66935b7281c42f9918b6` |

## Evidence-ready report schema

1. Exact prompt/stable study ID `audience_v3_20261013`; distinguish implemented automatic sampling, admitted physical pilots, fit/export proof and final FRESH results. Root-plan historical sections are context, not current execution status: its top status still predates accepted cpu-02 preparation. Use immutable accepted records for current claims.
2. Intervention: TRAIN 9,360 = unchanged PH3 TRAIN rehearsal 6,240 + new AU3 TRAIN 3,120; NEW validation 1,560; sealed FRESH 1,560. Give per-split families/audience-expression clusters and class supports only from accepted release/audit fields, not prior PH3 supports. Runtime automatic batches are a separate composition: 24 AU3 originals +8 PH3 rehearsal per32, six audiences each2actual/1hard-clean/1mild-source, rehearsal4sensitive/4clean; actual invariant expansion64 and fixed guard16. Distinguish automatic per-cycle sampling from the offline full-TRAIN controller.
3. Data truth/novelty: assistant-provisional labels with independent assistant review, not human annotation. Bounded label/component/expression/historical checks and retained R1/R2 failures; no universal semantic-independence claim. Shared broad privacy concepts remain allowed. V3-only FRESH; three fresh originals exceed Tiny64 (maximum67), while all V3 inputs fit512 (maximum73). No Tiny FRESH test or old binary benchmark extrapolation.
4. Fixed training method: CPU four threads, deterministic float32; Torch2.12 CUDA-build environment used on CPU. AdamW encoder/pooler LR2e−5, heads1e−4, weight decay0.01, dropout0.1; effective64 via microbatch16; weighted sensitivity/visibility CE plus mean positive-weighted category BCE; fixed category threshold0.5. Dynamic147 updates/epoch,147 warmup,4,410 maximum updates,30 max epochs,5 min epochs/patience5, strict min-delta0.0001, trained-epoch-only NEW-validation selection. The final partial effective batch is16; each completed epoch is9,360 exposures, not147×64. Document actual stopping reason, not a promised30 epochs.
5. Component table below, then selected/terminal asset pins, actual finite/native inventory and changed encoder/pooler/head proof, retention/resume audit and actual native/export numerical parity evidence. Keep probe evidence, within-version reload and direct cross-version comparisons distinct; report actual verifier environments/sample counts instead of inheriting EN3 claims.
6. All six selected CURRENT-before/new-after packages sealed before model-side FRESH access; both before and after are newly run on the same FRESH cases. Explicit requested sole layer[4], actual sole layer[4], pinned native identity, empty hints, raw requests/responses and error-inclusive denominators. Final expected workload is6×1,560=9,360 accuracy RPCs; separate warmups. Do not import old EN3 development metrics as the before result on this new fixture.
7. Accepted final comparison tables: tier before→after visibility accuracy and P0–P4/PU recall/confusions; sensitivity accuracy/recall and clean specificity/false positives; category exact/macro/micro F1 and per-category P/R/F1/support; full joint correctness and relevant declared slices; same-case gains/regressions and paired error denominators. Action under/over-distance sums, affected-case counts and worsened pair counts are separate quantities. Use counts/denominators alongside percentages. Include family-cluster and expression-cluster interval sensitivity with dependence-qualified interpretation; neither one-way clustering proves all crossed dependence removed. Descriptive latency remains separate from quality and does not establish a causal speedup.
8. Sources/reproduction: committed code plus actual retained working-source closure, protocol, admission/data pins, parent/ORIGINAL pins, training/exports/native audits, registry, analysis/raw inventory and independent final audits. State exact replay uses captured source bytes because unrelated dirty dependencies are preserved outside scoped commits. Record failed cpu-01 preparation as preserved pre-model evidence and cpu-02 as the admitted run, without implying failed fitting or altered recipe. End with measured limitations and unresolved checks, not production promotion.

## Reusable component-history table schema

| Tier | PH3 selected head-only ancestry | EN3 selected joint ancestry | Prior EN3 completed work (history only) | AU3 completed / selected joint epochs | AU3 completed / selected updates | AU3 completed / selected TRAIN exposures | Selected cumulative encoder / pooler epochs | Selected cumulative privacy-head epochs |
|---|---:|---:|---:|---|---|---|---|---|
| Efficient |12|19|24|pending / pending|147×completed /147×selected|9,360×completed /9,360×selected|19+selected /19+selected|31+selected|
| Balanced |7|14|19|pending / pending|147×completed /147×selected|9,360×completed /9,360×selected|14+selected /14+selected|21+selected|
| Quality |4|4|9|pending / pending|147×completed /147×selected|9,360×completed /9,360×selected|4+selected /4+selected|8+selected|

These cumulative selected histories describe the saved package's ancestry, not all discarded optimizer work. AU3 terminal ancestry uses completed epochs instead of selected epochs. Upstream language-pretraining epochs/steps remain unknown. Do not add previous EN3 completed24/19/9 to selected ancestry19/14/4 or combine PH3-only epochs with encoder epochs. Add actual best validation objective, stopping reason, elapsed fit time and selected/terminal manifest columns or a second compact table once audited.

## Immutable evidence already available

- Code prerequisites `8e414f07b37e12f66984f0737c6d75c9fce72e57`; controllers `965005646a5874dde60232e5f3dd0d53e52eb786`; integrated tested tree `e9241f920bbebf9e3328b3abf2137804d5509d28`.
- `data/release-07/manifest.json` SHA256 `41cfd9e476f3d0a17c2a4997efab2afbb6b044c5fbd55217b0614525a2571fe0`; TRAIN `e28bd8b56eb2e8b9b0aa395c8415de77082f9dd258e4fd8e8ebb648e7d6bda10`, validation `32a1231bd74ca7f1e1c373a9b3b45294c428d7d471d899a69d21b772824ed3c2`, FRESH `e965c21a0d43babc0984f46eb70785c8d66d878e00e647eefb9565f219b2da0c`.
- `runs/cpu-02/protocol.json` SHA256 `ba7f39909edeb404b233df8a9ae5871d43ade43a4ac62a11a66640c830afc71d`; 175-file source closure `d5230944e2fc2f747d70e5a26cfbfccd603ec6636c35ecdd50d6ba307e321f47`; `planning/preparation-admission-accepted-02.json` explicitly accepted by root.
- Normal automatic pilot `32dd58c887675ad78b88c43f5148a05df4fe14ff82f34067da98392a98bd367e`; V3 physical pilot `ad0faa63f8cd632d790ab3b08c5c24ed5a6de122e3df6db9755214dac5d8ab47`; final independent pilot audit `ebde2c9d281f11093b2baac5cc18a031fdb08f68a647a01126422f2e0d0fe471`, preserved immutable copies under `planning/preparation-evidence-02/`. Normal automatic HEADS/FULL source/publication mechanics passed. V3 HEADS/FULL actual fits completed but both candidates were guard-rejected; this is mechanics evidence, not accepted quality/promotion.

No AU3 final epoch, selected export, FRESH metric, improvement or tier-ranking number is populated by this planning assignment. Later authoring begins only on root's stable evidence/ownership GO; final independent doc review checks those claims against accepted records. Validate links, Bibkey uniqueness, LaTeX structural consistency and the exact owned/reverse/staged patches; do not rerun model/test suites for prose alone.
