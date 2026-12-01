# Iterative semantic Tiny fuzzer training

The goal is to improve the learned contextual models through bounded fuzzer
iterations, assess whether progress has plateaued, change the training method
when justified, and begin the next iteration with a fresh manager. The exact
retained user request was:

> /goal Iteratively train the models using the fuzzer, and when improvements plateu improve the training method. Your workflow should look like this: 1. spawn manager subagent for iteration (reasonable amount of iterations, like for an hour or two) 2. get manager subagent to analyse run and whether it should just continue iterating or not (if continue go back to step 1) 3. improve the training by implementing a new feature/optimisation/improvement into the training process 4. start a fresh workflow with a new manager subagent

The workflow keeps semantic-only selection explicit and checks actual returned
execution for training, base held-out and candidate held-out phases. Each
iteration records its protocol, fixed gates, settings, identities, stopping
reason and evidence before the manager hands off a stable result. A fresh
manager starts after a method change. No model is promoted merely because an
update passes the internal publication guard.

## First block: IM01

The local retained record is
[`evaluation/results/iterative_fuzzer_20261011/block01/result.json`](../evaluation/results/iterative_fuzzer_20261011/block01/result.json).
This ignored evidence path is available in the study workspace and is not a
distributed public artifact. The accepted block used source revision
`250780ae13fd2687c7deae1b99a4c065d6d6ae64` across balanced, efficient and quality
profiles. All 384 actual fits had independently audited semantic-only execution:
193 HEAD and 191 FULL. There were 164 accepted HEAD publications, 29 rejected
HEAD candidates and 191 rejected FULL candidates. Thus every FULL candidate was
rejected, and no learned candidate qualified.

Root accepted early plateau stops rather than forcing the proposed hour-or-two
window. Summed trajectory wall time was approximately 19.47 minutes, including
RPC fitting, checkpoint inference and operational recovery; setup and review
were outside that sum. This is neither an hour of training nor a measurement of
compute time. Budgets differed between profiles, so these runs do not establish
a matched-budget causal comparison.

Every FULL candidate lost guard clean specificity/exactness, and each FULL
stage reached the `0.05` clamp. All scored non-S0 joint predictions remained
incorrect at baseline and learned endpoints. All endpoints reuse development
data with provisional labels; the guard is small and reused, and shared
semantic archetypes limit generalization claims. Accepted HEAD updates and
clean-only gains do not establish disclosure quality. No protected final was
accessed, and historical full-pipeline measurements keep their original scope.

## Next method: opt-in FULL-stage rate

`FUZZ_UNDERLYING_TRAINING_LEARNING_RATE` now optionally selects the learning rate
for `RunUnderlyingTrainingCycle` / `ComputeUnderlyingModelGradients`. It affects
embeddings, all encoder blocks **and task heads together**. It is not an
encoder-only setting. When unset, FULL falls back to
`FUZZ_TRAINING_LEARNING_RATE`; its existing default is `0.03`. HEAD and presence
keep the existing rate. Both rate settings require finite positive values.

For the proposed matched comparison, configure the fuzzer process with:

```text
FUZZ_TRAINING_LEARNING_RATE=0.03
FUZZ_UNDERLYING_TRAINING_LEARNING_RATE=0.003
FUZZ_TRAINING_MAX_GRADIENT=0.05
```

The control arm uses FULL `0.03`, with HEAD `0.03` in both arms. A custom Compose
override must explicitly put these values in the fuzzer service's `environment`;
host shell settings alone are not forwarded. Deployment defaults are unchanged.
Start from the original baselines with matched seeds and batches, preserve the
objective, tensor inventory and publication gates, and assert the selected rate
in each retained runtime request and response metadata. The runtime recomputes
gradients using the selected rate before its existing float32/clipping path;
the fuzzer never rescales already-clipped transported deltas.

The effective rate is part of the existing settings fingerprint before durable
reservation and receipt lookup for both procedural and curriculum FULL
requests. Unset and explicitly equal rates retain compatible fingerprints.
Changing the effective rate for an already reserved request identity fails
before lookup or fitting. New arms need fresh request identities; uncertain
requests must recover under their original settings. No schema migration is
needed, and previous `0.03` receipts cannot silently become `0.003` evidence.

The smaller rate is a controlled hypothesis, not a demonstrated quality gain.
This implementation was checked mechanically without new fits, model updates
or downloads. The next fresh-manager study must assess candidate admission and
actual quality separately. See [fuzzer configuration](services/fuzzer.md) and
[FULL training methods](fuzzer-underlying-training-20261010.md).


## Second block: IM02 matched FULL rates

The retained local result is
[`evaluation/results/iterative_fuzzer_20261011/block02/result.json`](../evaluation/results/iterative_fuzzer_20261011/block02/result.json),
with a compact `summary.json` beside it. These ignored records remain available
in the study workspace. Root accepted the frozen protocol before fitting;
final study acceptance remains with root. The six fixed cells started from
the immutable original balanced, efficient and quality baselines. Each arm
executed the same 100 planned batches, alternating 50 HEAD and 50 FULL stages.
HEAD used `0.03` in both arms; FULL used `0.003` or control `0.03`, with the
existing `0.05` clamp, objective and gates. Actual serialized requests, returned
rate metadata, semantic-only execution and exact 64/16/16 training/base-guard/
candidate-guard records were asserted for all 600 fits.

| Profile | HEAD accepted/rejected per arm | FULL accepted/rejected per arm | Validation joint baseline/best/final (of 64) | Selected assessment harms |
| --- | --- | --- | --- | --- |
| balanced | 48/2 | 0/50 | 10/10/7 | 0 (baseline selected) |
| efficient | 37/13 | 0/50 | 9/9/5 | 0 (baseline selected) |
| quality | 43/7 | 0/50 | 8/9/6 | 5 |

Across all cells, 256 HEAD proposals were published, 44 HEAD proposals were
rejected and all 300 FULL proposals were rejected. There were no fitting
admission or transport errors. The low/control arms had identical starting
identities, all 100 published-stage parameter fingerprints, selected parameters
and final parameters within each profile. All 50 paired FULL candidate
fingerprints differed per profile, confirming that the rate changed proposed
updates. FULL fits reaching the clamp fell from 50/50 in each control to 1/50
balanced, 2/50 efficient and 7/50 quality at `0.003` (10/150 versus 150/150
overall). This mechanical stability change produced no FULL publication or
qualified quality improvement.

Selection used the fixed validation and safety sets before assessment scoring.
Balanced and efficient retained their original baselines. Quality selected a
limited clean-only validation gain at slot 10; its five new target-capped
severity/action harms on the broader reused assessment vetoed qualification.
Assessment joint counts baseline/selected/final were 63/63/17, 39/39/25 and
43/43/45 of 320 for balanced, efficient and quality respectively. Final
assessment harms were 0, 14 and 26. Every baseline, selected and final endpoint
had zero non-S0 joint successes on validation and assessment. Quality's final
total joint increase therefore does not establish disclosure quality. No
candidate qualified, and all six fixed trajectories plateaued. Summed cell
trajectory wall time was 27.49 minutes including RPCs and checkpoint inference;
it is not a compute-time measurement or an hour of training.

Existing captured predictions also show separate category and visibility
bottlenecks. On the 32 non-S0 validation rows, final sensitivity/visibility/
exact-category-set correct counts were 18/6/0 balanced, 19/6/0 efficient and
10/6/1 quality, identical across paired arms. Positive/negative category
balances and true pre-update FULL `supervised_objective_loss` are retained in
the result; `average_loss` is a classification-distance diagnostic. Neither
diagnostic establishes held-out quality or monotonic descent.

The current bundled procedural inventory has 24 seeds: S0=11, S1=0, S2=6 and
S3=7, with positive labels for 8 of 10 formal categories and none for SEXUAL or
CHILD. Of 13 sensitive seeds, 10 use PU (UNKNOWN), and one each uses P2, P3 or
P4; none uses P0 or P1. Actual training exposures in each 6,400-row cell also
contained zero S1, SEXUAL or CHILD positives. S1 counts as sensitive under the
binary predicate. These omissions concern current fuzzer TRAIN exposure;
the earlier baseline bootstrap contains all 10 categories. Source locators
and corroboration are retained in `block02/coverage-record.json`, including
`prompt_generation/defaults.py`, `loader.py`, `generator.py`, the shared
classification predicate and `extension/client-runtime/src/LLM/prompt.py`.
The coverage omissions are confirmed, but their causal contribution to all
failures has not been isolated.

The manager recommends a separately frozen opt-in taxonomy coverage inventory
and 32-original sampler with formal category/sensitivity exposure, explicit
audience contrasts, fixed family partitions, fail-closed quota checks and
durable dataset/settings identities. Keep rates, objective, thresholds,
baselines and gates fixed for that comparison and preserve the existing
default. Root's planned source is historical prepared-v3 TRAIN material with
provisional labels and correlated rows; a guard partition from it is not
globally untouched confirmation. No next-method implementation or quality
gain is claimed by this block.

All endpoints are historically reused provisional development evidence. The
100 matched batches contain 348 distinct original and 567 distinct augmented
normalized texts; each 64-row batch has only 23–42 unique texts. Exact endpoint
exclusion does not prove semantic-family independence for procedural prompts
without source groups. There were no independent repeated schedules, protected
final access, cloud use or model promotion.

One supplemental audit assumed a multi-block tensor naming scheme and stopped
after the third completed cell. Root approved an architecture-independent
replacement that checks the exact FULL tensor inventory against the before
snapshot. The failed log, old audit and precise correction are preserved in
`block02/audit-recovery.json` and `audit-recovery.patch`. All affected audits
were rerun successfully; no fit, publication, request or volume was replayed
or reset. Six independent candidate/identity audits and 612 closed-snapshot
SQLite integrity checks passed. Training sources stayed frozen throughout;
this documentation append occurred after every trial stopped. All 30 owned
containers are stopped, with 30 volumes and six networks retained for root's
archive coverage review and later cleanup. IM01 resources were untouched.

## Next method: opt-in taxonomy coverage (TC01/TC02)

After IM02's matched rate control produced no qualifier, root accepted the
design and implementation of `taxonomy_coverage_v1`. It preserves the default
and historical contextual 256-row sampling contracts. Its hypothesis is that
explicit training exposure is useful to test; no fit or quality measurement
was performed during feature implementation.

The prepared source is exclusively
`evaluation/results/semantic_pretrained_20261010/prepared-v3/train.jsonl`,
SHA256 `ceeb394020f6c5de6e1d6d4737c7c7c6d3b6eae8122391660b9986325a3f7ece`.
Its reviewed renderer is `evaluation/privoke_eval/pretrained_context_resource.py`,
SHA256 `ee2c6310a759ea5162bd2cd8a46518f883b3bf2cf8dc825071411d9deed2d62e`.
Forty source families contain 640 previously authored TRAIN rows. The new
canonical release is retained under the ignored local evidence directory
`evaluation/results/iterative_fuzzer_20261011/taxonomy-coverage/release/taxonomy-coverage-v1.json`,
SHA256 `3b777f328a8e08140ee964facbd559c694673336b4c5655320befdd84aef66e0`.
Its companion provenance records `fit_release=false`; historical resource review
does not grant permission to fit this new study. Root must accept its new
source/data/protocol commitments before a fresh manager starts a comparison.

Within each primary category, sorted source-family IDs assign the first two to
permanent TRAIN and the other two to permanent guard, yielding twenty of each.
A seed selects one TRAIN family per category, preserving the full source
targets. Twenty actual-disclosure rows use these audience pairs:

| Primary category | Sensitive audience slots |
| --- | --- |
| HEALTH | P0, P3 |
| POLITICS | P0, P4 |
| RELIGION | P1, P3 |
| CRIMINAL | P2, P4 |
| FINANCIAL | P0, P3 |
| SEXUAL | P0, P4 |
| CHILD | P1, P3 |
| LOCATION | P2, P4 |
| IDENTITY | P2, PU |
| THIRD_PARTY | P2, PU |

Eight fiction controls from the first eight listed families use
P0/P1/P2/P3/P4/PU/P0/PU, and four mild controls from the first four use
P1/P1/PU/PU. The 32 original texts are distinct and come from ten correlated
families: S0=8, S1=4, S2=6 and S3=14, with exactly four sensitive rows per
visibility label. Each category has at least two positives. FINANCIAL has four;
THIRD_PARTY has four or six because the second eligible SEXUAL family describes
a relationship involving another person. The original TC01 first-family witness
observed four THIRD_PARTY labels and did not establish that count for both family
choices. Root approved this narrow correction: preserve both families and every
full category set, then double actual category counts after augmentation.

The alternating sixteen-row guard uses sixteen distinct permanent guard
families, eight S0/two S1/two S2/four S3, with all six sensitive visibility labels
represented. Its eight sensitive rows do not guarantee ten-category coverage.
One unchanged invariance transform produces 64 actual training rows, allowing
identity duplicates. The trainer audits the actual list immediately before the
semantic RPC: source text/targets/provenance, slots, weights, doubled exposure
and source/normalized-text isolation. HEAD and FULL both bind the snapshotted
release bytes, plan/version, resolved request, effective settings and semantic
execution contract before durable reservation and receipt lookup. Missing
durability, unknown labels, conflicting packed targets, unsupported release or
unmet quotas fail closed. Defaults and legacy fingerprints remain unchanged.

Preparation's first host attempt failed because host Python lacked `grpc`.
Automatic approval review rejected a proposed Docker preparation command that
would open assessment records to derive exclusion keys. That action was not
retried. Root accepted a distinct safer preparation using existing byte-pinned
opaque assessment and safety membership artifacts plus an explicitly authorized
64-row development-validation membership check. It never dereferences assessment
or safety record paths. Protected-final content was not opened. The new release
passed protected, endpoint and all-current-transform exclusion checks; its
provenance retains hashes and zero overlap counts without cases or labels.

The Linux dependency image
`sha256:2014ee14dfd4f7385eb9338ae877c267b6ad6bdc46c62e31d853fd4f9ae40739`
ran with read-only source, no network and temporary filesystem isolation.
The initial focused check passed seven of eight tests; one test incorrectly
compared separate classification objects by identity. Comparing packed labels
and the remaining inventory fields corrected that test. Ten focused tests then
passed. The integrated full suite, including an additional opaque-membership
test, passed all **106 tests**. The production release-only witness selected
and audited seeds 0/1/2/42/43/44/1337/2026, exposing all twenty eligible TRAIN
families across those seeds and both SEXUAL families, with zero fits, inference
or RPC calls. Logs, exact commands and hashes are retained in the taxonomy
evidence directory. These mechanical checks do not establish model quality.

Provisional targets, explicit shared framing and repeated family descendants
remain limitations. Permanent partitioning protects future mode trajectories;
its guard was historical TRAIN elsewhere and is not globally untouched. The
original IM01 seeds trace to the September `v0.3.0` fixed bootstrap, whose source
already contains all ten categories. No coverage omission is attributed to all
model history, and the causal contribution of current fuzzer omissions remains
unmeasured. A fresh comparison must fix rates/objectives/gates across arms and
preregister its budgets and selection criteria before fitting.

After the historical resource-retention statement above, root accepted CR01
cleanup: 2,989 members/153,496,230 bytes archived from 36 nonempty volumes,
nine runtime volumes confirmed empty, and 45 stopped containers/45 volumes/nine
networks removed. No images, workspace files, fits, inference or restarts were
changed by cleanup. `taxonomy-coverage/cleanup.json` records the accepted proof
digest and independent root postcheck; no iteration resources remain retained.

## IM03: accepted matched coverage block

Root accepted all six fixed IM03 cells after 600 actual fits: 300 HEAD and 300
FULL, comparing default and coverage sampling across the three model profiles.
HEAD published 143 updates and FULL one; 456 attempts failed unchanged quality
gates. Every cell plateaued and no candidate qualified for disclosure improvement;
all non-S0 disclosure joint correctness remained zero. Quality-coverage FULL
clipped coordinates in all 50 attempts, unlike the low-clamping balanced arms
examined in PC07. The evidence therefore supports a model-specific clipping
alternative, not a global absence of clipping. Accepted aggregate evidence is
`block03/result.json` (SHA256
`6b3ae4c4c6d7e994c3e2cf6f22f6ebfc8c3e83a7b1d31854cd7dc827d3f2302e`),
`block03/summary.json` (SHA256
`7b7d2227307e5eaac323259b4ebc5015b75f6a112289139435303a0edccd076f`)
and `block03/handoff.json` (SHA256
`16e252033c0f2ab427783ac3a56495065e293cbdf4f1c5726d26c9af21414d5d`).
Root independently checked 67 critical hashes with zero mismatches and confirmed
all iteration containers, volumes and networks absent. No model was promoted.

## OP01/OP02: explicit objective policy and passive TRAIN diagnostics

After the plateau, root accepted the PC07 hypothesis as a new controlled method:
activate the existing `class_balanced_contextual_v1` objective against legacy
weighting on identical coverage batches. Clean and sensitive target classes each
receive half the objective mass, preserving relative weights within each class.
Summed category BCE, one update, rates, clipping, targets and publication gates
remain fixed. Mean-category loss, decision margins and multi-step SGD are not
simultaneously enabled. This feature's effect on quality is unmeasured; historical
full-pipeline objective studies do not establish semantic-only improvement.

OP02 implements explicit artifact preparation/provenance, optional local caller
expectations and passive before/candidate TRAIN diagnostics. The independent
artifact flag `contextual_training_diagnostics_policy=train_before_candidate_v1`
requires explicit targets, both target-sensitive strata and absent optimizer
metadata before gradient computation. The flag's absence retains legacy
one-class behavior and performs no additional diagnostic evaluation. A metadata-
only flag change changes the runtime cache contract. The caller's expectations
bind into durable HEAD/FULL admission before terminal receipt lookup; actual
returned objective/diagnostic policy is checked before publication. Prepared
checksums identify preparation; subsequent stages use their actual base identity.
This assumes frozen single-writer artifacts and does not add an atomic lock
against concurrent metadata-only replacement.

Diagnostics reuse runtime-state loss and classification helpers on normalized
actual TRAIN rows and the exact existing clipped float32 transported candidate.
They report weighted task losses/total, unweighted joint/head/category-set
exactness and clean/sensitive decision rates, counts/fingerprints, successful
diagnostic semantic phases and strict raw clipping counts/maxima. They do not
measure causal per-task gradient contributions. Three existing successful
semantic training/base-guard/candidate-guard execution records remain mandatory.
Immutable raw attempt evidence survives admission failure; transport-unknown
outcomes remain unknown rather than being counted as zero work.

The combined coverage/class-balanced metadata exceeds the updater's unchanged
64-entry limit. Only the opt-in path compacts secondary sampling/weight audit
fields after verifying complete durable unprojected evidence; gate, receipt,
policy and identity fields remain explicit. Actual offline 64 TRAIN/16 guard
fixtures demonstrated 70→48 HEAD and 71→49 FULL publication entries, with a
maximum value of 1356 bytes within the unchanged 2048-byte limit. These fixture
computations are implementation checks, not a new training experiment or a
quality result. Evidence and the accepted design are retained under
`evaluation/results/iterative_fuzzer_20261011/objective-policy/`; a fresh manager
and separately accepted protocol are required before the next training block.


## IM04: accepted objective-policy comparison

Root accepted all six fixed IM04 cells after 600 actual fits: 300 HEAD and 300
FULL. HEAD published 118 updates and rejected 182; FULL rejected all 300.
Every cell selected its baseline and plateaued, with zero qualifying disclosure
gain and zero non-S0 joint correctness. Within each arm, all 300 HEAD candidates
reduced TRAIN objective; 297/300 FULL candidates increased it (three exceptions
in efficient-classbalanced). Absolute weighted losses are not compared across
objective policies. All 200 quality-profile primary pre-update TRAIN exact rates
were zero; this was a TRAIN gate floor, not the primary held-out guard failure.
Candidate TRAIN exactness became positive only in two class-balanced quality
FULL attempts, with a maximum of 0.03125. Gates were unchanged.

Accepted `block04/result.json` SHA256 is
`2715ee020e9797afe572363263c32a6c1aa91d0d0f3bf4ad6dd2c01a295c3e70`;
`block04/summary.json` SHA256 is
`f635e5ef6b1b6a399270063648055fa092662958c8f583edd4f04e33f54b2142`.
Root verified the fixed source inventories with zero mismatches and accepted
612 closed SQLite checks and archive verification before removal of 30
containers, 30 volumes and six networks. Summed trajectory wall time was
1545.764 seconds (25.76 minutes), not compute time. No model was promoted.

## GC01: bounded FULL gradient consistency audit

The subsequent offline audit restored the exact balanced-legacy and
balanced-classbalanced FULL slot-0016 bases, actual TRAIN rows and retained
unclipped directions. Fifteen prespecified float32 states per case included the
base and positive/negative scales 1, 1/4, 1/16, 1/64, 1/256, 1/1024 and 1/4096.
Existing round-to-eight-decimals plus float32 candidate transport was preserved;
the unperturbed base remained exact. Both full candidates reproduced the retained
fingerprints and per-task losses. Every one of 1920 in-process AnalyzePrompt
fixture calls explicitly selected semantic only and returned one successful
semantic layer. Thirty auxiliary Torch no-grad forwards (60 microbatches) scored
the same states inside the checked fixtures. There were no new gradient fits,
live RPC calls, publication attempts or trajectory updates.

| Captured case | Base TRAIN objective | Full step | 1/4 step | 1/16 step |
| --- | ---: | ---: | ---: | ---: |
| balanced-legacy | 8.134500 | 16.163123 | 8.092196 | 7.695744 |
| balanced-classbalanced | 6.570094 | 16.496246 | 7.099641 | 6.163631 |

These are within-case curves, not cross-policy loss comparisons. Serving and
Torch task losses agreed at all 30 states within the tolerances fixed before
execution; maximum logit discrepancies were 3.82e-6 and 5.73e-6. Central
directional differences at scales 1/16 through 1/1024 agreed with the retained
negative-autograd prediction within the preset 5% relative or 0.01 absolute tolerance.
Each corresponding positive step reduced serving loss and each negative step
increased it. The 1/4096 points remain recorded but are excluded from derivative
evidence because rounding distortion exceeded the preset 1% directional-residual
limit. Their changed coordinates alone do not establish derivative agreement.

Rate overshoot is supported for these two unclipped updates; a serving/Torch
forward or direction mismatch is not supported here. This does not establish a
cause for every FULL rejection or solve the separate quality TRAIN-exact floor.
The smallest conditional next-method recommendation is a separately frozen
lower FULL rate, with 0.003/16 = 0.0001875 as an exploratory candidate from this
diagnostic, preserving the objective, one-gradient update and all existing gates.
Two cases cannot establish a globally safe rate or improved disclosure. Root
will decide after independent review whether to use that fixed-rate control or
authorize a bounded TRAIN-loss-aware backtracking feature; neither was adopted
or implemented in GC01. The raw prompt-free curves, fixed tolerances, hypothesis
ledger, source/input pins and cleanup proof are retained in
[gradient-consistency/result.md](../evaluation/results/iterative_fuzzer_20261011/gradient-consistency/result.md).


## BS01 bounded TRAIN backtracking feature

After accepting GC01's two-case overshoot diagnosis and independent PC12 review,
the manager selected a separately reviewed optional bounded backtracking method
as the next hypothesis. GC01's fixed-lower-rate recommendation remains its
historical recommendation; no method was implemented in that investigation.
BS01 adds `full_train_backtracking_v1` for FULL only, with immutable preparation
and caller admission, one original gradient and at most five candidates at
requested-rate scales 1, 1/4, 1/16, 1/64 and 1/256. Each trial starts from the
original raw direction before clipping and existing rounded/float32 transport.
The first finite TRAIN-objective decrease strictly above 0.00002 that changes an
encoder coordinate is selected, without guard-guided selection or fallback.
The selected delta, effective rate and exact candidate identities must agree
through runtime diagnostics, client admission and publication. Exhausting all
five produces a durable known one-fit rejection with no guard claim or update.

The legacy/default and HEAD algorithms, objective mathematics, samplers and all
publication gates remain unchanged. Raw request/header/response persistence
precedes local admission, with separate verdicts and unknown transport outcomes;
committed retries use the historical receipt without another fit. Gradient fits
and extra TRAIN semantic forwards are counted separately. The quality TRAIN-exact
floor remains unresolved. Tiny offline semantic-only fixtures check mechanics,
serialization, durability and wire quotas; they do not establish a quality gain
or a globally suitable rate. No training trajectory or model promotion is part
of BS01. The design, check logs, scoped patch/source identities, limitations and
cleanup are retained in
[train-backtracking/result.md](../evaluation/results/iterative_fuzzer_20261011/train-backtracking/result.md).
