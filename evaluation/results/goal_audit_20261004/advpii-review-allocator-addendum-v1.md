# Fixed allocator addendum: blind review preparation

Prospective supplement to `advpii-review-preparation-design-v1.md` (SHA `b482e355f0689b319fd6f3ba2a69e02e0589f149a7483977526a2f45b3f0f3b0`), before sampling/review labels. No source rows, private keys, packages or models accessed. Root accepts the bounded review pool up to 12,096; this note fixes the allocation algorithm without changing source, protocol, quotas, master seeds, endpoints or label scope.

## Inputs and immutable eligibility

Pure API proposal: `allocate_reviewed_components(components, reviewed_rows) -> AllocationResult`; `sample_allocated_rows(allocation, reviewed_rows) -> PartitionSelection`. No I/O, fitting, model output or additional randomness. Caller supplies complete closed components, protected/conflict exclusions, fixed pool/package/review commitments and validated provisional labels. Canonical component IDs come from the approved full-source helper, including excluded/unreviewed bridges. They are never recomputed on a sampled subgraph.

Capacity counts only previously selected review-pool **canonical duplicate representatives** with validated labels, structural eligibility, recoverable native-value requirements, no component exclusion and no unresolved review. Existing preparation must bind the duplicate representative mapping before labels; no new deduplication or representative choice is performed by this allocator. Unreviewed/uncertain/ineligible or nonrepresentative members still belong to their complete component, but contribute zero capacity.

Three quota strata:

- `positive`: native `positive` and reviewed present only.
- `ordinary`: native `negative` and reviewed absent only.
- `hard`: native `hard_negative` and reviewed absent only.

Native ordinary/hard-negative rows reviewed present remain counted in descriptive native/review cross-tabs but do not fill the positive quota. No stratum substitution. Counts are capacities for this fixed experiment, not claims that native categories determine broad truth.

Fixed quotas `(positive, ordinary, hard)` are test `(1000,750,250)`, validation `(1000,750,250)`, training `(2000,1600,400)`. Evaluation positive and absent classes each require 200 **represented distinct full components**; training has no component floor. Absent combines ordinary/hard strata for its component floor, not its row quotas.

## Exactly one component order and greedy allocation

1. Sort all full component IDs lexicographically. Apply Python `random.Random(11102026).shuffle` once. Record Python version, the privately stored order digest and the exact implementation hash. Do not shuffle per partition or retry.
2. Visit partitions in order **test, validation, training**. For each, restart at the beginning of that same shuffled order, skipping components already assigned to an earlier partition or excluded by protection/conflict.
3. Maintain uncapped accumulated stratum capacities and sets of chosen components with available positive rows or available absent rows. A component contributes a class only if it has at least one eligible representative in that class.
4. Assign an unassigned component to the current partition if **either** (a) it has at least one row in a stratum whose accumulated capacity is below that stratum's quota, **or** (b) evaluation still lacks its 200-component floor for a class and this component has at least one eligible row in that class. Otherwise leave it unassigned and continue. Assignment owns the **whole component**, including members outside the review pool and all overshoot rows; no member is available to a later partition.
5. After assignment, add all of the component's eligible stratum capacities without truncation, and update both class-component sets. Stop that partition's pass at the first point where every capacity reaches its quota and both applicable component floors are met. Overshoot is unused capacity, not permission to move rows elsewhere.
6. If the single pass ends short, return a failed result with aggregate shortages. Do not try a different ordering/seed, revisit earlier partitions, backtrack, search alternative allocations or label more rows. Do not proceed to later partitions or publish any prepared dataset. Preserve the selected component commitments as failed evidence.

Tie rules are fully resolved by the one component order. Within a component, canonical rows are ordered by signed numeric UID. A component contributing to multiple outstanding criteria is assigned once and supplies its capacities to all of them. A component already assigned to test cannot contribute to validation/training, even when most of its rows are unused.

## Deterministic row caps with actual floor representation

After all three allocation passes succeed, select rows from their assigned components only:

1. For each evaluation partition, take the **first 200 chosen components in allocation order** that have positive capacity; choose the smallest eligible positive UID from each. Independently take the first 200 chosen components that have absent capacity; choose the smallest ordinary UID when available, otherwise the smallest hard-negative UID, from each. Thus ordinary precedes hard when both are available for the absent anchor. A mixed component may supply one positive and one absent anchor. There is no class overlap at the row level.
2. Anchors already count toward their own native-stratum quota. Each evaluation quota is at least 200 in every stratum that could receive anchors (positive1000, ordinary750, hard250), so these 200-per-class anchors cannot exceed a stratum quota. Assert this explicitly rather than silently trim an anchor.
3. For each partition/stratum, canonical-sort the remaining eligible assigned representative UIDs, excluding anchors. Shuffle once with a domain-separated deterministic stream derived from sampling master seed `13102026`: `stream_seed = int.from_bytes(SHA256(canonical_UTF8_JSON(["privoke-clean-row-fill-v1",13102026,partition,stratum])), "big")`, then `random.Random(stream_seed).shuffle`. Canonical JSON uses compact separators and no extra whitespace; partition names are `test`, `validation`, `train`, strata `positive`, `ordinary`, `hard`. This derives repeatable streams from the unchanged master seed; no configurable seed or additional draws are allowed.
4. Take exactly the remaining quota from each stratum. Training has no anchors. An insufficient remainder is an internal-contract failure, not an opportunity to change component allocation. Sort final selected rows by signed UID within each stratum and concatenate positive, ordinary, hard for deterministic serialization.
5. Recheck exact quotas, unique representative IDs/text keys, at least 200 selected components for each evaluation class, complete-component disjointness, protected exclusion and original-training prefix preservation. Sampling must not claim a floor merely because an unrepresented component was assigned. Nothing unused can enter another partition.

## Return data and tests

AllocationResult privately records chosen component IDs/order, per-partition uncapped capacities, class-component sets, stage/status and immutable input commitments. PartitionSelection privately records selected UIDs and native/review strata. Public receipts contain only hashes, exact selected counts, represented-component counts, capacity overshoots, exclusion/unknown cross-tabs and aggregate failure reasons. No ID/key/membership/text/value/span lists or raw exceptions in public output.

Required synthetic tests: a large positive component fills row capacity but cannot satisfy 200 components; floor-seeking continues after row overshoot; a mixed component is assigned whole and anchors both classes; ordinary/hard anchors obey preference and quotas; selected anchors survive fill; unused overshoot never crosses partitions; native negative reviewed present supplies no quota; unknown or excluded bridge rows preserve membership but no capacity; protected/conflicting component yields no candidates; duplicates/nonrepresentatives count once; input permutation leaves order/selection identical; exact domain-stream reproducibility; last-pass shortage returns failure without alternative seeds/search; exact final class-floor checks catch dropped anchors; missing commitments/response coverage refuse allocation. Tests use synthetic structures only, with no real review/fitting.

This is deliberately a deterministic feasibility attempt, not an optimizer proving no feasible assignment exists. A greedy failure may occur even where a different allocation could work; it remains a protocol stop. Pool adequacy, reviewer decisions and actual allocation outcome remain unknown. Root must review this supplement and implementation before packages; no fitting or default promotion follows. Child telemetry unavailable; writes stopped.
