# Approved empirical scope for future paper rewrites

This document records the user's instruction of 17 October 2026: **“Document inside the paper directory that these studies should be the only ones covered in future rewrites”.** It fixes the empirical scope established by the accepted no-appendix revision in [main.tex](main.tex), committed as `e839593cdd3d13bd26046b30ebc62a9dd89ca37a`. The selection rationale and acceptance evidence are recorded under **NOAPPX17** in the [revision record](research/rubric-rewrite-20261017.md#noappx17-self-contained-paper-with-a-reduced-evidence-set).

**The following seven evidence units, plus the eighth detector-precision unit authorized on 24 October 2026 (below), are the only empirical studies to cover in future manuscript rewrites.** Preserve the set, all retained treatment arms and material negative findings. Expanding, replacing or removing a unit requires a direct user instruction changing this scope. The existence of historical results, newly available measurements, an earlier manuscript, or a recommendation in an old review does not authorize a scope change.

## Current format and expansion authorization, 18 October 2026

The user requested: **"Now, Please restore them, along with the format of the original template (not the Monash one, but from before that). Document that now the paper no longer has a page limit, and that the appendix section can be added back in. The original introduction can be merged with the current one, so that the introduction of PriVoke outlines the precedents and the variables which influenced the research. However, keep any changes you have made to the introduction (not reductions, but refactors). This can also be done for methodology and discussion, as nuance often requires more pages to expand".**

**There is now no manuscript page limit, and appendices are permitted.** This supersedes the ten-complete-page cap and no-appendix requirement of 17 October. Restore the original `IEEEtran` conference format and four-author order (Nicholas Bisset, Manpreet Sahadevan, Nixon Ngai, Sanoop Mallissery), preserving the current title, abstract, contribution wording and substantive refactors. Restore readable normal-size contribution text; the former compact contribution-box exception is no longer needed. The three pinned model-card links may remain in the previously authorized small footnote.

Merge the earlier motivation, precedents and research variables into the current introduction, and expand methodology and discussion where explanation was cut for length. Appendices may elaborate policy, measurement definitions and reproducibility for the retained evidence units. **This format authorization does not reopen the excluded empirical studies below.** Keep all retained arms, adverse results and evidence boundaries. Preserve the archived internal submission at `old/Internal Submission.pdf`; the current external-version output is `main.pdf`. The [expansion record](research/external-version-expansion-20261018.md) records historical sources and merge choices.

## Authorized extension, 17 October 2026

The user subsequently requested investigation and testing of RQ3/telemetry for live performance monitoring and usage/development statistics, integration of verified results, and making V3 the standard models while retaining V1 as older models. The user clarified: **“results here cannot be generated as there are not enough concurrent users to produce test results.”** These direct instructions authorize the bounded expansions of units 6–7 below and the corresponding implementation description. They do not authorize claims of real-user monitoring usefulness or a return to omitted adaptation catalogues. RQ2 wording must acknowledge the measured pretrained FULL learning gains while retaining every AD14 rejection and its no-publication boundary.

## Authorized eighth evidence unit, 24 October 2026

The user instructed: **"It seems that this balances better specificity with lower recall. Integrate these findings into the paper and the system for permanent installation"**. This direct instruction authorizes an **eighth evidence unit, detector precision** (record [DETPREC-20261024](research/detector-precision-20261024.md)): the regex precision repairs, case-preserving detector input for the regex and NER layers, and the NER span/category post-filter, together with the permanent installation of that configuration. It is the only scope change made by this instruction.

Boundaries:

- **Detector-layer evidence only.** The unit measures the regex and spaCy NER layers (explicit layer selection `["regex","ner"]`, execution asserted). It is not LLM-only, semantic-only or full-product evidence, and its scores must not be mixed with the semantic-only units 3 and 5 or the full-product units 1, 2, 4 and 6. Annotation-presence scoring is not contextual authorization.
- **No other excluded study is reopened.** The excluded families listed below, including the historical 502-row development comparison as a reported *catalogue*, remain excluded. The development, personalized-synthetic and OpenAI-synthetic sets enter only as the declared design, check and held-out splits of this unit, with their reuse and post-review status disclosed.
- **Units 1 and 2 are not revalidated.** The full-product package comparison and the targeted detector ablation (including their rule-block counts, the 139 shared unnecessary restrictions and the zero converted NER findings), as well as the installed probes and cost studies of units 4 and 6, were measured with the pre-change detector configuration (lowercased regex/NER input, unrepaired rules, unfiltered NER). They remain historical full-product/ablation measurements and must be described as such wherever they could be read as current behaviour. Unit 3 and unit 5 use the sole-semantic path, whose lowercase input is unchanged, but were not rerun for this change.
- **Final endpoint use.** The unit's held-out result is a single detector-layer scoring of the 498-row final endpoint already opened for unit 3, run once for both configurations after the installed defaults were frozen, aggregates only. It is not a new protected confirmation and does not change unit 3. Only the regex and NER layers were scored.
- Numerical results enter the manuscript only from actual reruns recorded in DETPREC-20261024; none may be estimated.

## Authorized follow-up integration, 24 October 2026

After the eighth unit was authorized, the user instructed on 24 October 2026: **"Test all of these in parallel and integrate promising ones"**. The follow-up tests ran as separate tasks, and this instruction authorizes integrating their settled findings into units 1, 2 and 8 only (record [DETPREC-FOLLOWUP-20261024](research/detector-precision-followup-20261024.md)):

- **Unit 8, paired uncertainty** (`research/wt-a-stats`, `bf5e24c1`): exact McNemar and grouped paired bootstrap on the detector-layer results. The held-out regex specificity gain (3 discordant rows against 0, p = 0.25) and recall cost (0 against 3, p = 0.25) are reported as not statistically significant, the held-out union as "no detectable change" without equivalence, and the synthetic-set changes as significant. Point estimates are kept. The final endpoint has been used a second time for the same frozen pair and is consumed.
- **Unit 8, action-level finding**: the 72 personalized BLOCK-to-WARN transitions and the `student_id` rule (`fix/regex-fp-reduction`, PR #5, `e70e3a2e`), added after the endpoint scoring. Held-out and other counts describe the configuration before that rule.
- **Units 1 and 2, full-product rerun** (`research/wt-h-product`, `91b4ee83`): this supersedes the "Units 1 and 2 are not revalidated" bullet above for units 1 and 2 only, with the revised detectors at `55cbd1e5` (without the `student_id` rule). The 139 shared restrictions and the zero-converted-NER statement stay labelled as historical pre-change measurements, and the current-default results are added as a clearly labelled full-product rerun. Units 4 and 6 remain pre-change measurements.

Boundaries. No other result is authorized by this entry: Wave 3 fresh held-out results, robustness fixes, NER-model alternatives, span scoring and the annotation study are pending and need a later pass *(25 October 2026: integrated under the entry below; the annotation study remains unrun)*. The rerun reuses the AU3 FRESH partition, which has now been scored twice and is not a fresh confirmation; keep the full-product, detector-layer and semantic-only evidence separate; numerical results enter the manuscript only from the cited records.

## Authorized rework and fresh held-out integration, 25 October 2026

The 24 October instruction **"Test all of these in parallel and integrate promising ones"** covered the follow-up programme around unit 8. On 25 October 2026 the owner then made two decisions about its outcome. After the registered fresh test of the first revision failed its union-recall non-inferiority hypothesis, the owner chose the option named "Rework", recorded verbatim in the registration `docs/research/preregistration-detector-v3-20261025.md` as: **"Rework the regex rules that cost recall (validators that dropped real identifiers, driver-licence gate, child/family) with a general labelled-identifier rule, then test on a new registered draw of fresh positives. Waive the N+R doc check; hold lg for now."** After the registered scoring of that rework, the owner decided: **"Ship the rework"**. The shipped configuration is K (`fix/regex-fp-reduction`, pull request 5, freeze `b7e716c3`, head `c8ceaacc`). Together with the 24 October instruction, these authorize integrating the settled follow-up findings into unit 8 and its follow-ups (record [DETPREC-HELDOUT-20261025](research/detector-precision-heldout-20261025.md)):

- **Shipped configuration K**: the labelled-identifier rules, checksum downgrades and the student-identifier rule, described from the final code, with its development record and the standalone student-identifier record (`42f8f529`).
- **Registered fresh held-out v2 and v3** (`research/wt-w3-score` `1344070c`; `research/wt-v3-score` `40b6ee61`; registrations `research/wt-f-fresh` `57e3cb7b`/`37b02251` and `research/wt-p-prereg3` `8523fe5d`/`8295a7ab`/`bf91b113`): report that the first revision failed the union-recall non-inferiority test (-1.37 points, interval -1.95 to -0.79), that the rework's union-recall loss against the original detectors (-1.05 points, interval -1.70 to -0.41) is significant relative to zero and inconclusive only relative to the registered margin, that BLOCK-level recall is level, that specificity gains rest partly on second-look negatives, that the loss is source dependent (Privy), and that K is shipped by owner decision rather than by meeting the registered promotion rule. Exploratory analyses stay labelled exploratory.
- **Supplementary results**: span-level scoring (`research/wt-s-spans` `e829ad86`, development data), NER models and role (`research/wt-g-nermodels` `70d1da09`, `research/wt-d-nerrole` `3bd22f21`: GLiNER dropped, larger spaCy models held or comparator only), robustness probe and default-off fixes (`research/wt-c-robust` `33b6e6b5`, `research/wt-r-robustfix` `b3d11a50`: gaps found, fixes held, documentation check waived, passes largely circular) and host-process latency (`research/wt-l-latency` `efe0e719`).
- **Annotation study protocol** (`research/wt-e-annot` `d00baa11`) is planned and not run: mention only as future work and a limitation.

Boundaries. All of this is detector-layer evidence (regex, NER, their union; explicit layers, execution asserted) and stays separate from semantic-only units 3 and 5 and from full-product units 1, 2, 4 and 6. The full-product rerun of units 1 and 2 and the installed probes and cost studies of units 4 and 6 predate K and must be described as such. Report negative and inconclusive results plainly (the loss against the original detectors, the failed H2, the inconclusive H7, the dropped GLiNER model, the circular H5 and trivial H6 passes). Do not claim that the registered promotion rule was met, that K improves recall against the original detectors, that robustness fixes or larger NER models are shipped, or any F2 specificity or contextual-authorization result (F2 adjudication and the label-noise audit are pending). This entry authorizes no new execution and no further excluded study; numerical results enter the manuscript only from the cited records.

## ASIACCS 2027 revision authorization, 16 November 2026

The user instructed on 16 November 2026: **"Read the email conversation, and work on any outstanding improvements."** That instruction refers to the supervisor's review thread ("Paper Completion", 15 October to 13 November 2026). It authorizes the improvements that thread still leaves open, tracked in the [ASIACCS revision plan](../docs/plans/asiaccs-2027-revision.md). This entry supersedes the format of the 18 October entry above, but nothing else in it:

- **Format.** Use the ACM `acmart` `sigconf` template as an anonymous submission, with `\bibliographystyle{ACM-Reference-Format}` and `\bibliography{sample-base}`. Limit the main paper to 12 pages; references and appendices together may add up to 10 more pages. Remove all author details from the paper and the released code. The IEEEtran four-author format, the no-page-limit rule and the `\scriptsize` exceptions are historical. ACM typography must not be altered.
- **Presentation.** Make Tables I–III and the appendices more concise. State the methodology and system behavior mathematically where appropriate. Add pseudocode for the main PriVoke workflow and the guarded update, and present key findings as graphs. Make each security property explicit and link it to its experiment. Distinguish the standard V3 path from the legacy update path. Specify the guarded-update acceptance and rejection conditions formally.
- **New experiments authorized for execution and, once recorded, for manuscript coverage.** Four experiments are authorized:
  - End-to-end adversarial privacy-evasion evaluation, reporting attack success rate (ASR). This is a product end-to-end task, so the full pipeline is permitted, with results kept separate from LLM-only results.
  - Security testing of the guarded update mechanism.
  - Authentication and communication-security negative tests.
  - A WARN intervention experiment (WARN+CONFIRM or WARN+MASK/EDIT).
  
  Each new experiment becomes a new evidence unit numbered after unit 8, with its own record under `research/`.
- **Not executable by agents.** The independent human-labelled contextual dataset needs at least two human annotators. Agents may prepare its materials but must not generate or simulate the human labels.

The excluded families below remain excluded. The separation rules and the source-pool preservation rules still apply. Numerical results enter the manuscript only from the cited records.

## Evidence units 9 to 11, ASIACCS 2027 revision, 16 November 2026

The three records below implement the experiments authorized by the 16 November 2026 entry above and are the ninth to eleventh evidence units. Each is reported with its record's scope label and is never pooled with another unit, with the semantic-only units 3 and 5, or with the full-product units 1, 2, 4 and 6. The unmet properties and negative results of each record are reported as such. The independent human annotation study remains unrun and enters only as a limitation and future work (tooling status: [annotation packet](../docs/research/annotation-packet-status-20261116.md)).

- **Unit 9, adversarial privacy evasion** ([ADVEVADE-20261116](research/adversarial-evasion-20261116.md)). Product pipeline (regex, NER and V3 balanced semantics, explicit layers, in-process runtime). A secondary, non-registered use of F4 after its registered use; not a fresh confirmation. Fixed, non-adaptive transforms, so the ASR is a floor; report it with baseline protection and the specificity confound.
- **Unit 10, guarded-update and authentication security tests** ([UPDSEC-20261116](research/update-security-20261116.md)). Live legacy update and streaming services on loopback with synthetic state; the standard V3 path is read-only. Mutual-TLS rows ran against a stand-in terminator. Report the unmet properties as missing mechanisms, not bypasses.
- **Unit 11, WARN intervention** ([WARNINT-20261116](research/warn-intervention-20261116.md)). Detector-layer (regex and NER) evidence on development data; the semantic layer was not run. WARN+MASK is opt-in and off by default; WARN+CONFIRM is an analytic bound in the user-compliance rate, not a measurement.

## Supervisor structure and cross-platform validation, 17 November 2026

The user instructed: **"Implement the plans that you have created now. Also ensure that additions and improvements suggested by Sanoop are in those plans if they have not been added and implemented alongside everything else."** The supervisor's thread (17 October) asked for a nine-section structure and an Evaluation subsection on "Cross-platform/provider validation". This entry authorizes two things:

- **Reorganizing the manuscript into that structure.** Goal G14 in the [ASIACCS plan](../docs/plans/asiaccs-2027-revision.md).
- **A new evidence unit 12, cross-platform and provider validation (XPLAT).** It covers installed-extension probes on Windows browsers against a local synthetic receiver, and the provider request-shape fixtures in the extension test harness.

Boundaries:

- **Record.** [XPLAT-20261117](research/cross-platform-20261117.md) is the unit 12 record; it is installed-extension enforcement on Windows with a synthetic receiver and the regex and NER runtime, and is kept separate from every other unit.
- **No live providers.** No prompt is sent to a real LLM provider, and none of the user's accounts are used, without separate approval.
- **Not representative of real providers.** Fixtures are synthetic or derived from code; they do not establish real-provider compatibility.
- **Same separation rules** as the other units.

## System description follows the current implementation, 25 November 2026

The user instructed: **"Ensure that the state of the paper is updated to the state of the implementation. Leave a page or so (of the 12) for additional information to be added once stage 13 is done."** Later the same day the user instructed: **"make it reflect the latest changes (including the rewrite), although it paper should avoid saying it was rewritten and should just say it was written in rust."**

The implementation (feat/rust-rewrite) no longer contains components that several retained measurements used, including the V1 update service and the gRPC-Web bridge. Root therefore put a choice to the user, and the user chose option (a), **"Describe Rust, relabel old"**. Root relayed the decision as follows:

- The system sections describe the Rust build.
- The earlier security, latency and probe numbers stay, labelled as measured on the earlier prototype.
- G2, G6 and G7 become pending re-measurement, which Stage 13 fills.
- Detection results are unchanged.

The user accepted that this implies a prior build existed. The approved label is "earlier prototype build"; the paper must not say "rewritten", "ported" or "migrated".

What this entry records:

- **System description.** Sections 4 and 6, Figure 1, Definition 1, Algorithm 2 and the table of model families now follow the Rust implementation, without describing a rewrite. They cover:
  - the V3 guarded update: admission, drift bounds with the cumulative cap, the recomputed guard, the retention gate, Ed25519-signed publication, compare-and-swap and receipts;
  - routine training of all three V3 tiers, with V1 models kept for detection only;
  - in-service mutual TLS with a role policy and no reverse proxy;
  - the native-messaging controller with sandboxed analysis workers (Python by default, an optional Rust worker for the selections it claims);
  - the controller-owned telemetry reporter.
- **No new empirical result.** This entry adds none. Stage 13 records on the Rust branch (13c-1, 13d-1a) and the Rust telemetry audit record are not integrated; the Stage 13-P integration covers them.
- **Build-dependent numbers.** These are kept unchanged and labelled as measured on the earlier prototype build:
  - the installed probes (33) and cross-platform probes (73 per browser; Edge 61/73; 166 page-hook tests);
  - the V1 and V3 installed cost results, including the request accounting and the resource windows;
  - the telemetry finite audit, ledger checks and operational run, including the report-call timing;
  - the 91 update and authentication rows, with Tables `tab:updsec` and `tab:gaps`.
  
  The root report of 25 November 2026 lists them for review.
- **Pending markers.** Every statement that waits on re-measurement of the current build is wrapped in the macro `\pendingStageThirteen{...}` (grep `pendingStageThirteen`). The markers are in:
  - the abstract;
  - the threat model;
  - Table `tab:security_goals` rows G1, G2, G6 and G7;
  - Section 4.3 (update gates);
  - Section 4.4 (reporter audit);
  - Section 6 (re-measurement);
  - the RQ1 answer (transport);
  - Section 7 (update attacks, authentication, cross-platform);
  - the discussion and the conclusion;
  - Table `tab:threat_defense` (three rows);
  - the security appendix (gaps).
  
  Stage 13-P replaces each marker once the current build is measured.
- **Page budget.** The body ends on page 11, leaving page 12 for Stage 13 results. To make room, environment and artifact details, the finite telemetry equation and some update, authentication and cost details moved to the appendices.

## Stage 13 evidence units 13 to 15 and the over-length finding, 7 December 2026

Decision D9 of the [Stage 13 plan](../docs/plans/asiaccs-stage13-experiments.md#open-decisions-user-only), recorded there as **"Approved 3 Dec 2026 (13-P may fold 13c and 13d in under the new REWRITE_SCOPE entry; PR #6 waits until after submission)"**, authorizes the paper to describe 13c and 13d as measured on the Rust build, with per-build labels. The end-to-end evasion experiment (13b) implements the "End-to-end adversarial privacy-evasion evaluation" authorized by the 16 November 2026 entry above. The over-length policy is the user's decision of 6 December 2026, **"Keep it warn to scan if the semantic layer is on"** (recorded in [long-input-windows-sizes-20261206](../docs/experiments/long-input-windows-sizes-20261206.md#decision-6-dec-2026) and implemented by pull request 7, merge `5f141c3`). This entry authorizes the following units and finding for manuscript coverage; it authorizes no new execution.

| Unit | Record | Scope label | Build label in the paper |
| --- | --- | --- | --- |
| 13, installed-extension evasion | [E2EEVADE-20261202](research/e2e-evasion-20261202.md) | product pipeline (installed extension, end to end); detector-level arm product pipeline (in-process) | earlier prototype build (`feat/asiaccs-s13b2` `66d1979`: gRPC-Web bridge and Python runtime), Chrome 158 and Edge 158, headless |
| 14, V3 guarded-update attacks | [V3UPDATK-20261126](research/v3-update-attacks-20261126.md) | update path (Rust V3) | Rust build (`90fcd35`; container images from `b3ed95b` and `4d1b8ba`; real-weight rows on `4d1b8ba` plus `f693e52`, not clean) |
| 15, authentication and authorization | [AUTHZ-20261126](research/authn-authz-20261126.md) | transport (Rust); update path (Rust V3) | Rust build (`4e3f0ed`) |

Boundaries:

- **Separation.** Unit 13 is never pooled with unit 9 (in-process, 8,299 protected prompts) or with any semantic-only or detector-layer unit; its seeds are a 1,500-seed sample of the same frozen Stage 3 set, so it is not an independent confirmation of unit 9. Units 14 and 15 are never pooled with unit 10 (prototype legacy updater, stand-in TLS terminator); unit 10 remains a retained prototype measurement.
- **Build labels.** Unit 13 measures the earlier prototype build and does not test the current native-messaging transport or the Rust controller; the `\pendingStageThirteen` markers on those stay. Units 14 and 15 measure the current Rust services. Use "earlier prototype build" and "Rust build"; the paper must still not say "rewritten", "ported" or "migrated" (25 November entry).
- **Unmet and qualified results stay visible.** Unit 13: Firefox not run (installed 134.0.2, extension minimum 142.0); five hex items per browser delivered without an analysis request (scored as evaded); the 1,005 failure-only pairs per browser reported at the detection level; per-row elapsed times are host-load diagnostics with four parallel lanes and must not be reported as latency (Stage 13f owns latency). Unit 14: C11g, a candidate at exactly the retention allowance, is accepted by design; C8b (cumulative drift cap) ran in CI only; the rollback-to-pin defect F1 found by the run and its fix; the v3-training healthcheck finding F2 (not fixed); every real and container row is on the efficient tier; fit timings are planning data, not results. Unit 15: the 24 `not_denied` positive controls; the kept gaps (shared telemetry reporter credential, telemetry identity, workstation loopback plaintext); one run on one host over loopback.
- **Over-length finding.** Inputs above 512 native WordPiece tokens are not semantically inspected. The paper states the adopted policy (semantic layer status `unavailable`, decision WARN "inspection unavailable", the prompt is still sent; another layer's BLOCK wins; a genuinely failed layer still fails closed), the affected share of unit 13 rows, and the measured windowed-inference alternative, which a design choice set aside in favour of the WARN, with its trade-off numbers from [long-input-windows-sizes-20261206](../docs/experiments/long-input-windows-sizes-20261206.md) (aggregates only). It is a limitation and a negative result, not a fix. The window study ran in process with the Python analysis code of the separate experiment branch `feat/long-input-windows`, not the measured build; its fail-closed and WARN rows are derived from the same per-item scores, not run in the extension; its per-item results are local and not in the artifact. The paper presents keeping the WARN as a design choice, not as a measured proof. Importing `docs/experiments/long-input-windows-sizes-20261206.md` onto this branch is an owned-path exception approved by root on 7 December 2026; the imported copy notes that this branch's policy is the WARN contract of `5f141c3`. Unit 9's over-length numbers remain measurements of the earlier fail-closed behavior and are labelled as such.
- **Not yet authorized for results.** 13a (independent human-annotated set), 13e (layer ablation) and 13f (end-to-end overhead) have no record. The manuscript may carry them only as disabled placeholders and, if they are not run, as limitation text; it claims no result from them.

## RQ1: Detection and enforcement

1. **Full-product contextual package comparison, all three tiers.** Retain historical and updated efficient, balanced and quality packages on the same 1,560 authored provisional cases (810 sensitive, 750 clean). Distinguish label-and-action joint agreement, allowed-action agreement and binary classification. Keep paired gains and losses, the shared 139 unnecessary restrictions, package/configuration confounds and the absence of independently adjudicated contextual truth. This is full-product evidence with actual cascade execution recorded, not a semantic-only result. See [pipeline aggregates](research/pipeline-comparison-20261014.json).

2. **Targeted balanced-package detector ablation.** Cover only the full `[2,3,4]`, no-rules `[3,4]` and no-NER `[2,4]` contrasts on the same package, inputs and policy. Retain both the action-agreement improvement from 1,409 to 1,530 and the eighteen lost correct actions, with under-restriction increasing from twelve to thirty. Preserve the declared paired uncertainty/grouping limitations. No-NER equality applies to this fixture with zero converted NER findings; it does not justify disabling NER generally. See [controlled-study evidence](research/controlled-studies-20261014.md). *(24 October 2026 note: the historical pre-change measurement stands; the follow-up full-product rerun with the revised detectors is authorized above, and under it NER no longer converts zero findings.)*

3. **Frozen final 498-row semantic annotation-presence check, all six arms.** Retain all historical/updated tier pairs, the 236 positive/262 negative targets and full confusion counts. Explicit sole-semantic execution, frozen selection, source-group uncertainty and no subsequent tuning are essential. Keep poor updated specificity of 13.36–21.76% alongside recall/accuracy gains. Annotation presence is distinct from contextual authorization and official character-masking/F2 scoring; it is not a controlled continuation of the full-product target. See [final semantic aggregates](research/final-semantic-evidence-20261014.json).

4. **Thirty-three installed receiver-enforcement probes.** Retain the installed Linux Chromium/native path with the historical balanced detector and synthetic HTTPS receiver: eighteen unchanged-body sends and fifteen zero-send outcomes. Preserve WARN forwarding, failure versus reduced-layer fallback, disabled-protection bypass and recovery. Keep earlier failed captures separate. These probes establish the declared request behavior, not real-provider compatibility, cross-platform coverage or user benefit. See [installed-client evidence](research/installed-client-evidence-20261014.md).

8. **Detector precision (regex repairs, case-preserving input, NER post-filter), detector layers only.** Added 24 October 2026; see the authorization above and [DETPREC-20261024](research/detector-precision-20261024.md). Report the regex/NER/union annotation-presence confusion counts, recall and specificity for the pre-change and installed configurations on the declared splits and the one-shot held-out run, stating plainly that the held-out union is essentially unchanged, regex specificity rises at a small recall cost and no net NER benefit is established, with the design-set reuse, post-review status and single-model limits. Keep it separate from every semantic-only and full-product unit. *(Follow-up above: report the held-out regex differences as not statistically significant. 25 October 2026 note: add the registered fresh held-out results, the shipped rework K and the supplementary checks of the entry above, with the same separation from semantic-only and full-product units.)*

## RQ2: Updates and retained behavior

5. **Matched HEADS/FULL continuation and its sixteen-case retention guard.** This is the only adaptation experiment to report. Retain seeds 42/43/44, the common intact pretrained balanced base with zero task heads, matched 4,096 exposures/64 steps, all six terminal candidates and the unchanged base. Preserve the 1,080 reused-case assessment, exclusions and actual sole-semantic in-process scope. Distinguish allowed-action assessment from the guard's single derived target action. Keep paired gains and losses, directional harms, all FULL rejections, HEADS 42/44 passes and HEADS 43 rejection. No candidate was published; a small guard and weak base do not establish protection without regression. Do not restore empirical publication/client-refresh success claims from excluded experiments. See [controlled-study evidence](research/controlled-studies-20261014.md) and [aggregates](research/controlled-studies-20261014.json).

## RQ3: Systems and privacy overhead

6. **Installed browser cost and model selection.** Preserve the historical V1 360-decision/twelve-profile rules/NER experiment, all six transport/action cells, execution split, whole-container resources and sampling limits. Add the accepted genuine installed standard-V3 study: 480 timed balanced attempts in four profiles, four resident detector arms, actual layer/model identities, all eight transport/arm distributions and paired profile median-increment ranges. Preserve the two untimed quality-tier BLOCKs on one benign prompt across fetch/XHR, explicit three-tier/older-V1/default selections, and request-accounting boundaries. The detector-off baseline retains extension/native infrastructure; it measures activation increments, not extension-absent total overhead, cold loading or a causal V1/V3 speed difference. Both studies use synthetic local receivers, not provider traffic or user experience. See [historical client evidence](research/installed-client-evidence-20261014.md) and [standard-V3 installed evidence](research/v3-standard-installed-evidence-20261017.md). The earlier new V1 paired study and isolated AU3 component timing remain provenance in the [operational record](research/rq3-telemetry-evidence-20261017.md), not additional main-paper cost catalogues now that genuine installed V3 evidence is available.

7. **Telemetry finite privacy, estimator error and ledger/selection behavior as one reporting mechanism.** Retain the five domains, ideal and finite equations, three audited budgets, fingerprinted host and independent-uniform-entropy assumptions; disclose the small excess over nominal privacy loss. Preserve the 180-cell/10,000-repetition fixed-contributor simulation design and both already reported illustrative category cells at `n=80` and `n=8000`, including clipping, bias, RMSE and incoherent totals. Keep reservation persistence, concurrency and failure accounting, plus the 32-event order-reversal example. These properties do not establish representative or useful deployment monitoring, and the content bound excludes participation, delivery and metadata. See [telemetry evidence](research/telemetry-evidence-20261014.md) and [aggregates](research/telemetry-evidence-20261014.json).

The authorized unit-7 expansion adds controlled actual reporter/collector/SQLite operation from [RQ3-OPS-20261017](research/rq3-telemetry-evidence-20261017.md): 308 fixture opportunities, 184 reservations, 168 accepted reports, sixteen submission failures and 124 suppressed opportunities across 23 ledger fixtures; persistence, invalid-packet rejection, outage/recovery and synchronous report-call cost. Fixtures are not users. The event channel lacks performance fields, analysis/user denominators, dates/windows and checkpoint-specific attribution; separate Health probes do not establish autonomous monitoring. Preserve all earlier finite/privacy/estimator findings. No live-traffic usefulness, service SLO or representative deployment-statistics claim follows.

## Excluded from manuscript coverage

Do not reintroduce these omitted families as experiments, result catalogues, extra benchmarks or indirect claims:

- Small/large Presidio contextual comparisons and the restricted five-type external reference.
- The 2,000-row AdvPIIBench category experiment.
- The historical 502-row development comparison, adaptation grids, curricula, accelerated studies and their attempted-budget catalogues.
- The separate EN3-to-AU3 semantic comparison and full selected-epoch ancestry table. Keep only the compact lineage and native settings needed to interpret the retained package comparison.
- The other detector-ablation configurations, detailed per-label subgroup catalogues and repeated-call inventories as additional evidence. Preserve necessary denominators and dependence qualifications without turning repeated execution into independent samples.
- Historical host-RPC latency/RSS comparisons, training timing/CUDA-peak comparisons and browser-startup interval catalogues. The specifically authorized installed-V3 and controlled-reporting additions above do not reopen these excluded catalogues.
- The 195-pin/24-probe reconstruction capsule and fifty-three synthetic client-event tests.
- External systems' incompatible numerical-result rankings or detailed function tables. Qualitative, accurately cited related-work synthesis remains appropriate and does not expand the empirical study set.
- Duplicate result plots and detailed enforcement/update diagrams formerly carried outside the main paper. The current overview and necessary mechanisms remain in the self-contained account.

Underlying research records, aggregates, reusable assets and Git history remain preserved for provenance. Their availability does **not** make the omitted studies reportable in the paper. Exclude both favourable and unfavourable results from those families; never use omission to imply superiority or suppress adverse outcomes within a retained unit.

## Bibliography source-pool preservation

On 17 October 2026, the user clarified: **“Restore the sources only to the bibtex document, so that future rewrites can reference the previous sources. Also document that rewrites of the paper should not remove sources from the source pool”.**

Future paper rewrites must preserve every existing source record in the BibTeX source pool, including sources no longer cited by the current manuscript. Keep stable citation keys and retain verified metadata corrections. Removing an in-text citation may remove that item from the generated reference list, but must not delete its source-pool record. Do not replace the catalog with only the currently cited subset. The [bibliography audit](research/bibliography-audit-20261017.md) records the preserved 81-key catalog and its verification limits. This requirement preserves sources for future use; it does not authorize restoring excluded empirical studies or adding uncited sources to the printed bibliography.

Every rewrite must account for every source-pool record in the [source-use and restoration guide](research/source-restoration-guide-20261017.md): active numbered citation, linked model-card footnote, deferred source, or bibliography formatting control. Update the map when citation use changes, retaining the source identity, stable key, database location and recoverable historical context. Deferred entries remain in the BibTeX databases; an unused source need not appear in the printed references. A future version with relaxed formatting can restore relevant background or method citations after checking their claims and editions, but relaxing formatting alone does not change the approved empirical scope.

## Requirements for every rewrite

### Authorized formatting exception, 17 October 2026

For the architecture-figure and reference update, the user requested moving the three pinned BERT model-card references into small linked footnotes. This authorizes `\scriptsize` only within that model-card footnote, while retaining all three pinned revision identifiers and links. It does not authorize reducing body, table, caption or other footnote typography.

The superseded 17 October ten-page delivery instruction authorized a compact framed `minipage` in `\scriptsize` for the existing contributions block so it stays together across columns. The contribution wording and order remain unchanged; this permission does not extend to other body text.

- Keep the main account coherent and self-contained, with **no page limit** and readable template typography. Appendices may supply detailed definitions, methods and reproducibility for the retained units; essential findings and limitations must remain in the main account. The former ten-page/no-appendix restriction is historical and superseded by the 18 October instruction above.
- Preserve the three research questions, explanatory writing style, actual quantitative findings and relevant uncertainty. Preserve all arms within retained comparisons and material negative outcomes; do not cherry-pick a tier, seed, detector contrast or simulation example to improve the apparent result.
- Keep provisional labels distinct from independent ground truth; prediction agreement distinct from enforcement; full-product results distinct from semantic-only results; candidate assessment distinct from publication; and conditional telemetry content privacy distinct from participation or deployment utility.
- This scope document authorizes no new experiments, training, inference, scoring, resampling or protected-data access. New execution requires its own authorization; even authorized new measurements do not automatically enter the manuscript's approved scope.
- If a direct user instruction changes the approved set or format, update this document with that instruction and its rationale before the corresponding rewrite. Preserve the historical revision record rather than silently replacing its decisions.
