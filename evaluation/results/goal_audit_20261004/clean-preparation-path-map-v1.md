# Clean augmentation preparation: reuse map and smallest safe adapter

Read-only discovery checkpoint: 4 October 2026. No candidate Parquet/CSV rows,
locked development/final examples, models, or runtime resources were accessed.
The source card, archived source validator text, existing preparation code/tests,
and the prospective protocol
`D:\Git Worktrees\text-representation-control\Privoke-Research-Project\paper\research\clean-augmentation-protocol.md`
(the supplied stable revision `b05c08fa`) were read only. The protocol is
prospective; this note is not an implementation authorization. It requires an
approved source audit and reviewed whole-prompt rubric before row review and
fitting.

## Existing project primitives

| Path and symbols | Safe reuse / boundary |
| --- | --- |
| `evaluation/prepare-external-pii-study.py:34-58` — `canonical`, `digest`, `sha`, exclusive `write`, `opaque` | Reuse the canonical JSON, SHA-256, and exclusive-write conventions where their input contract matches. `opaque(kind, value)` uses domain `privoke-external-exclusion-v1`; retain that exact derivation for existing-key interoperability. Keep the new protocol/index hashes separately versioned. |
| `:57-89` — `canonical_group`, `identity_aliases`, `row_keys`, key-set merge helpers | Reuse the existing canonical parent/group and opaque ID/normalized-text key derivation for the current PIIMB/reference/expansion artifacts. `row_keys` presently covers IDs and normalized `training_text_key` values, but not a distinct exact-text key. Add a new exact-text key set in the new adapter; do not change the old key preimage or claim its normalized set proves exact-text coverage. |
| `:92-143` — `protected_index`, `reproduce_protection` | The saved `protected_index.records` already carries one direct `text_sha256` per selected row (`:112-115`), in addition to the ID/group/normalized-text key sets. Validate the approved saved index's record commitment, aggregate, and exact-key coverage, then compare each candidate's direct `SHA256(raw_text)` with those saved exact-text digests. Keep these direct exact-text digests separate from the domain-separated normalized-text key set. Do not call `reproduce_protection` or reload the original selection merely to regenerate exact-text protection. If the approved saved index or required coverage is absent/invalid, fail closed rather than reconstructing it. |
| `:145-174` — `read_references`, `bootstrap_texts` | `read_references` binds original train/validation only (3,832/968 rows, pinned digests, unique IDs, strict `bool` labels, text-key equality). It never constructs a dev/final path. `bootstrap_texts` extracts the generator's `training_samples` function and checks 43 nonempty anchors. These are reusable references for protected-key construction; keep their fixed historical checks unchanged. |
| `:176-290` — annotation decoders and source identity/serialization | Existing Nemotron/Meddies parsers are source-specific and intentionally require valid positives. They are not an AdvPIIBench adapter. New parsing must validate `llm_input` span offsets against the verbatim original string before any normalization, using `value_fuzzy or value` as the card requires. |
| `:292-345` — `validate_audit`, `source_rows` | `validate_audit` hardcodes exactly two Nemotron/Meddies views and their pins/schema/licenses. Do not broaden or weaken it. `source_rows` downloads a complete pinned Parquet file and verifies its bytes; it should not be used before the new source audit/rubric gate is approved. |
| `:346-470` — `CandidatePool` | Useful precedent for private SQLite staging, full split-file row-count checks, aggregate exclusion counts, whole-group caps, and keeping source text out of console logs. Not a reusable grouping engine: its current source-specific `eliminate_conflicts` detects identifier/text duplicates and annotation conflicts, but does not compute connected components over `input_id`, normalized/exact text, and identifier-value links. It can discard rows whose identity parse fails before their relationships are retained; and it models positives only. |
| `:471-490` — `recheck_partitions`; `:491-585` — `validate_inputs`, `prepare` | Reuse the fail-closed final overlap/disjointness style and fresh output/manifest conventions. The existing `prepare` adds two positive-only corpora to old train, keeps old validation, then assigns/dedupes groups per source. Its splitting order and hardcoded caps/protocol are not suitable for the new fresh train/validation/test experiment. Keep all historical interfaces and guards intact. |
| `evaluation/audit-external-pii-sources.py:242-355` — `audit_source`, `parquet_footer`, `main` | Useful metadata-only audit pattern: resolve exact immutable commit, bind license/card and file-tree metadata, verify Parquet path/size/hash/schema/footer, and state that no rows were parsed. Its exact source definitions are Nemotron/Meddies, so use a separate AdvPIIBench audit record rather than changing these constants. |
| `evaluation/tests/test_external_pii_preparation.py:48-342` — synthetic tests | Reuse the convention of temporary SQLite fixtures and no network downloads. Existing tests cover parent alias protection, span bounds/exact slices, unknown/empty annotations, conflicting duplicate labels, deterministic IDs, group assignment/caps, whole-group cap shortfall, reference preservation and output refusal. They do not cover transitive relationship closure or legitimate mixed-label components required here. |
| `shared/python/privoke_model/training_data.py:7-11` — `training_text_key` | Shared key is NFKC, lowercase, replaces `[at]`/`(at)`, removes spaces between digits, then collapses whitespace. Use it only as the specified normalized duplicate/protection key. Never use normalized strings as span offsets or substitute them for source text. |

The available validation command for existing preparation tests is
`python evaluation/tests/test_external_pii_preparation.py` from repository root;
these tests are synthetic-only. This discovery task did not run them or any
source-reading code.

## Pinned AdvPIIBench source evidence

Read-only source copies are in
`evaluation/results/goal_audit_20261004/model-next-step-source-metadata/`.
`scope-supplement.md` records a manifest SHA-256 of
`72dc1361bbcfedb9cd5e00f46d5145268ab6f98934f2beb1e7c8822ae32eedbf`, the pinned
card SHA-256 `f9398ce0313a25b987f5fb96193b488f5f0755e09116a78de665165772dd044d`,
and validator-source SHA-256
`cf3f2b65d0cd5bd608d73b373ce5d7e1d81b1a02e45e0615718958ffb7a922dc`. The source
revision is `02741d9f99a91b8fdcf48f4316a2c73be7a7449a`; the copies were not
executed. No Parquet/CSV or candidate row was fetched for this discovery.

The card declares CC BY 4.0, English, 104,728 train rows, and schema fields
`uid`, `input_id`, `category`, `attack_target`, `llm_input`, and `pii_spans`.
The published card totals are 80,936 `positive`, 22,560 `negative`, 1,232
`hard_negative`, and 114,101 spans. `input_id` links attack variants of the same
base prompt. The five native identifier types are credit card, phone, IBAN,
email, and SSN. The card also reports 1,098 exact repeated `llm_input` strings;
those rows have distinct UIDs/attack configurations and must not be blindly
deduped as accidental copies. The `pi_few_shot_safe` transformation is excluded
by the prospective protocol because exemplar identifiers complicate annotation
interpretation.

The copied `validate_release.py` is a release-check script, not a safe source
auditor interface: it eagerly calls `pq.read_table(...).to_pylist()` and opens a
hard-coded developer CSV path. Do not execute this copy. Its relevant source
contract is explicit: offsets are Python Unicode-code-point indices, and each
span must slice to `value_fuzzy or value`; normalization before checking offsets
can break labels. The new audit should hash/verify the pinned source and record
schema/footer metadata before any later row access.

## Minimal proposed architecture (not authorized to implement yet)

Use a new evaluation-scoped adapter plus focused synthetic tests; leave
`prepare-external-pii-study.py`, its audit, and its historical tests untouched.
The adapter may import `canonical`, `digest`, `opaque`, `row_keys`,
`read_references`, and `bootstrap_texts` under their existing contracts. Bind
exact protected-text checks to the **approved saved** PIIMB protected-index
records' `text_sha256` values after validating the records digest, aggregate,
and complete one-per-selected-row coverage. Do not call `reproduce_protection`
or reload those source examples to regenerate missing exact keys. If the saved
index is absent or incomplete, block. Keep direct `SHA256(raw_text)` exact keys
distinct from domain-separated normalized-text keys, and use a separate
versioned exclusion-union schema. The union must bind the original PIIMB
selection, original train/validation, 43 anchors, and the approved
Nemotron/Meddies train and both heldout artifacts. Existing
`all_exclusion_key_sets` covers only some of those sets; do not treat it as the
full union or retrieve missing keys from locked development/final files.

After exact source audit and a frozen machine-readable whole-prompt rubric, do a
bounded **count-only structural scan before the 8,000 provisional label
reviews**. It should report aggregate rows, categories, valid/invalid structural
records, groups and component-size/quota ceilings only; no values, texts,
identifier keys, row IDs or candidate predictions in logs. Candidate access
belongs to that later approved stage, not this discovery. A review audit must
then label both positive and negative candidates against the whole declared
ontology; empty spans/public text are not a clean label. No fitting should begin
unless source quotas and the per-class component floors are met.

For the actual preparation, stage every structurally usable row privately first
and compute transitive connected components over all usable links before
eligibility, annotation-label conflict, or protected-overlap filtering:

1. Native `input_id` prompt family.
2. Exact raw-text and declared normalized-text equality (both key types remain
   separately represented).
3. Same source entity `type` plus NFKC/casefolded native injected `value` with
   Unicode whitespace removed. Do not guess links from `value_fuzzy` or a model
   prediction. Preserve graph edges contributed by rows that later fail a
   category, span, rubric, or other eligibility check, including intermediate
   bridge rows.

The existing `CandidatePool` is a private-database precedent, but a new
component-closure stage is required: one failed/unknown member cannot erase a
relationship bridge. A SQLite-backed edge/key table with deterministic union-
find or equivalent full transitive closure is a bounded fit for the 104,728-row
source; count-only closure can also cheaply reject infeasible grouping before
manual rubric review. Keep each original unnormalized prompt and native offsets
as annotation authority; normalized keys are comparison-only.

After review, permit positive/negative members in one component when texts and
reviewed labels are compatible, and keep that component wholly within one
partition. Exclude the entire component for opposing reviewed truth on identical
exact or normalized text, an irreconcilable same-content assertion, or any
intersection with the full protected ID/group/exact-text/normalized-text union.
This catches a protected member's other variants through an excluded
intermediate bridge. Do not split components to rescue 900 hard-negative or
other caps. Assign fresh test groups first, then validation, then training;
sample only inside the assigned components. Fail before fitting if any exact
quota or minimum 200 independent components per class in validation/test is
missed.

## Required focused test map

New tests should prove the graph and protection contract with small synthetic
rows, without calling the dataset hub:

- Different-text reviewed positive and negative variants with the same native
  parent stay together and are not falsely conflict-excluded.
- Exact-text and declared-normalized-text collisions with opposing reviewed
  labels exclude the entire transitive component.
- Valid native annotation subsets remain compatible; malformed/mismatched spans
  and unknown labels are not silently assigned a binary target.
- An excluded/intermediate row still bridges siblings for protected-key
  exclusion; check ID, group, exact-text and normalized-text collisions.
- Canonical injected values link across attack variants; `value_fuzzy` never
  invents a link. Offset validation always uses original unnormalized text.
- Component assignment is deterministic and disjoint; group caps never split a
  component. Deliberately infeasible quota/group fixtures block preparation.
- Saved-index hash/record/aggregate/one-per-row exact-text coverage validation;
  missing or tampered index failure; original selection/reference/bootstrap
  union coverage; exact training preservation; fresh-output refusal; manifest
  hashes; and non-disclosure of row values survive synthetic preparation.

The protocol’s 48-case contextual fixture/action review is a later experiment
stage, not part of source preparation. Fitting, runtime, and final evaluation are
outside this discovery scope.
