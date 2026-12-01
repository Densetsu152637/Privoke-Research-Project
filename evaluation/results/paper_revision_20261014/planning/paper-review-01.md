# PAPER14 manuscript scientific and figure review

Status: ready for review; scientific/numerical/standalone-figure verdict PASS.
The narrow abstract correction below is verified fixed. No blocking finding
remains in the reviewed source and comparison figures. Full-PDF build/page
acceptance remains separately owned by the build worker.
Reviewer `/root/paper_comparators`, immediate manager `/root`; date 2026-10-14
Australia/Sydney. Read-only review of manuscript, bibliography, aggregate,
generator and actual figure pixels. This ignored file is the sole owned write.
No inference, fitting, model changes or figure regeneration was performed.

## Stable evidence reviewed

Writer handoff 01 established the initial source and figure versions. Review
continued across root-disclosed repair 02 (AMS font support and a research-record
hash typo), with figure/data/generator bytes unchanged. Main repair-02 hash is
`d26a7cc8804ebeab8f42e39143343d6fe4d6623d8741cbca291f272a5fa4ad86`.
Final minor-source delta will be recorded below before unconditional source
acceptance. Full-paper PDF compilation/page QA belongs to the build worker.

| Artifact | Reviewed SHA256 |
| --- | --- |
| `paper/research/pipeline-comparison-20261014.json` | `7671188a89e6319571339ff51bff9b386f21d2f2a1988d8fb5cb9f9c561f227d` |
| `paper/scripts/plot_pipeline_comparison.py` | `d71f75d4ec6526879fb7c83d75be4af02dc12f541ff3ba4b5addd628f1be5d1f` |
| `paper/figures/results-pipeline-comparison-manifest.json` | `6208028d0cbd543e5b2b7eaa1e98056bef609fb48a2f5fda2c6dfd209b3010f7` |
| `paper/figures/results-pipeline-v1-v3.png` | `5086514222fd1ab179f2632ae6bb99fceb57250ed03a3a02a2151ad4de593e86` |
| `paper/figures/results-pipeline-v1-v3-cost.png` | `26324adbf6eea07101df0b2c744c59cac48d39398eed432e4e7c622b7c4279b2` |
| `paper/figures/results-pipeline-presidio-reference.png` | `d597938bbf9f2e9f4ae005b58d6e3276185ded6f0f7bda1f6981ca1cd09cf22a` |

## Precision repair: resolved

P2, high confidence, `paper/main.tex` abstract (line 45 in reviewed source):
“Early contextual training grids retained none of 126 candidates” changes the
unit counted by the historical study. `docs/model-quality-study-index-20261006.md`
lists **126 completed update attempts**, including accepted/rejected attempts;
several grids explicitly performed no candidate endpoint inference. Replace
with “Early contextual training grids completed 126 update attempts and retained
no candidate.” This preserves the negative result without presenting every
attempt as an independently evaluated candidate. No new experiment is needed.

The research-record review-hash typo was already independently identified by
root and repaired by the writer; it is not a second substantive review issue.
AMS/booktabs compiler repairs concern source portability, not metric validity.

## Numerical and methodological checks

Passed an independent standard-library host-Python comparison of 184 aggregate
fields against accepted source analyses/resources. The check directly loaded
the tracked aggregate, PIPE3 `analysis.json`, six end-resource snapshots and the
accepted Presidio `analysis.json`; it did not import the plot generator's
validation function or study scoring helpers. Specifically:

- Six package totals for joint, action, sensitivity, audience and category exact;
  positive/negative confusion counts; category macro/micro F1; under/over counts
  and ordinal distances; errors, semantic-executed and regex-skipped counts.
- Six first-pass host RPC medians/p95 and peak process RSS conversions from
  bytes to MiB, with exact unrounded equality to source fields.
- Three paired V1/V3 joint and action tables, and six family/expression joint
  interval objects. The six quoted interval ranges in the manuscript round
  correctly from accepted PIPE3 analysis. This is source-consistency checking,
  not another bootstrap rerun; prior independent PIPE3 review owns interval
  recomputation.
- Presidio TP/TN/FP/FN and all six matched paired tables, including gains/losses,
  same-correct/same-wrong counts and net differences. The prior independent
  Presidio raw/protobuf audit is reused rather than repeated.
- All nine PNG/SVG/PDF figure output hashes match the manifest; manifest input
  and generator hashes match current bytes. Check command exited 0.

The new methodology preserves the 1,560/810/750 denominators, 35 families/24
expression groups, 260 cases per audience, reused/provisional status, explicit
nonempty full-pipeline selection, regex-first conditional skips, empty hints,
error-inclusive scoring and first-pass primary analysis. Three identical passes
remain repeatability evidence, not 4,680 independent cases. Native windows,
thresholds, backends and histories are disclosed; three V1 efficient over-cap
rows are retained with their actual skip/truncation behavior.

Selected epoch lineage agrees with `docs/pipeline-v1-v3-comparison-20261014.md`
and `docs/audience-v3-training.md`: PH3 head epochs 12/7/4; EN3 joint 19/14/4;
AU3 joint 11/6/4; selected encoder/pooler totals 30/20/8 and head totals42/27/12.
Discarded completed work and unknown upstream pretraining counts remain distinct.
V1 synthetic head bootstrap220/360/520 and zero optimizer-trained encoder epochs
are correctly scoped and not described as equivalent training exposure.

New results/discussion/limitations/conclusion agree with accepted sources:
joint gains427/557/653; action regressions3/6/0; quality joint879/1560 leaves681
incorrect; all V3 share139 over-enforced cases/248 distance units;109 regexBLOCK
cases skipped later layers. Trace provenance is not presented as an ablation.
PU audience losses56/65/21 and efficient PU joint102-to98 remain visible.
Presidio specificity exceeds all V1 packages; V3's higher binary rates coexist
with81/80/68 paired losses. No universal casewise dominance, causal architecture
benefit, promotion, generalization or controlled speedup is claimed.

## Literature and implementation interpretation

The new context table is faithful to the primary-source checks retained in
`planning/comparator-review.md`. Casper's 2025 institutional proceedings abstract
is cited separately from the materially different2024 preprint evaluation;
per-metric supports/settings remain unknown. HaS is explicitly2023v1 despite the
legacy key `HaS2024`, and its recovery-similarity/utility outcomes are not detection
rates. ProSan's2024v1 hiding rate counts privacy items and its name F1 concerns
private versus task-relevant names. PromptShield conference accuracy72.92% is
not converted into an invented numerator out of435 or attributed to its2026
thesis. Their source-reported values are not put on the local common score axis.

Existing citation keys and the new institutional/configuration bibliography
entries target the checked sources. The local Presidio measurements are
identified as one small-English native-recognizer configuration, not a literature
benchmark, an optimized strongest baseline or an independent human-annotated
contextual evaluation. Unsupported heads remain unmeasured. The paper correctly
distinguishes unchanged WARN forwarding from BLOCK prevention and from actual
sanitization/recovery functions. No new claim assumes external code parity.

## Actual figure-pixel acceptance

Viewed all three PNGs through the image tool (usable visual input), after reading
`D:/Git Repositories/Agent-Custom-Workflow/workflows/AGENTS.vision.md`. At the
rendered image scale, each passed: labels, numerators, denominators, point/bar
positions, colors/markers, annotation spacing, contrast and absence of clipping
or overlap that hides information.

- `results-pipeline-v1-v3`: 0–100% axes for joint/action; separate clearly labeled
  count axes for under/over-enforcement. Points use observed case counts rather
  than ordinal distances. All V3 shared139 values and zero quality under-count
  are visible. Connections denote paired package observations, not a causal fit.
- `results-pipeline-v1-v3-cost`: latency medians with line to p95 are distinguished
  from memory bars; axes start at zero; labels match accepted measurements.
  Manuscript caption/text supplies timing scope and fixed-order caveats.
- `results-pipeline-presidio-reference`: separate sensitive recall and clean
  specificity panels, counts over810/750, clearly distinct Presidio diamond and
  V1/V3 marks. No literature score or unsupported head enters this plot. Axis
  extends past100 only for whitespace; ticks stop at100 and values do not exceed
  their probability bounds. Caption clearly states ontology and workload limits.

PDF/SVG bytes are manifest-bound, but their standalone pixels and full-manuscript
page placement were not inspected by this reviewer. Full rendered-page and build
acceptance remain with the build worker. This review does not replace that gate.

## Scope and handoff

The review concentrated on newly written PAPER14 claims and their immediate
consistency requirements, retaining existing user edits and historical studies.
No audit of unrelated preexisting manuscript blocks or code changes is claimed.
Reuse unchanged loaded leaf/critic/research/data-analysis/coordination/validation/
Git owners from prior checkpoints; vision owner newly loaded before pixel QA.
No children, inference processes, servers, commits or worktrees are owned.
Root integrates the narrow correction, confirms final delta/hash and makes the
acceptance decision. No additional model/test gate is requested.

## Final source delta

Verified final manuscript SHA256:
`48ac5147af99e139e2d7da280007ac302b2caa59072e1ffe366db36341bae0b5`,
matching writer handoff04. The abstract now says “completed 126 update attempts
and retained no candidate.” Final source differs from corrected-prose handoff03
(`67bfb5711c99ac0af663f13b567cfcedd072986564f4a351ef2c1ce0b8b965bf`)
only by the T1 font declaration; verified by removing that single exact byte
sequence and recovering the handoff03 hash. Booktabs/AMS support changes do not
alter scientific prose. Figure/data/generator versions above are unchanged.

The corrected tracked research record SHA256 is
`310733ab7eee8e50af3819615aee828964f9edad2f094616224c912884c07e3a`;
its Presidio critic-review hash now matches the actual accepted artifact.
No scientific correction remains outstanding. Root may accept this review for
the bound source revision, while keeping build/PDF acceptance separate. Writes
cease with this final handoff.
