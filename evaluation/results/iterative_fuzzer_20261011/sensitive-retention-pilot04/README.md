# SR01 pilot04 integrated core

This static core is a minimal fork of the accepted pilot03 core under
`protocol-review/root-sr01-pilot04-plan.json` and the accepted rejection-audit
repair package. Root owns acceptance, trust, catalog bootstrap, storage, clock
and numerical releases. The new project is `privoke-sr01-pilot04-20261012`;
physical IDs use `sr01-p04` and source IDs use `SR01-PILOT04-`. All three older
pilots remain HALTED and immutable, each with one attempt, zero audited complete
fits and one unknown. Their clocks and historical outcomes are unchanged.

`audit_helpers.py` is byte-identical to the accepted package. Only the old
whole-map metric equality is replaced by `join_metric_scopes`: every physical
metric remains exact, and the cycle adds exactly `new_examples=32.0` and
`golden_examples=0.0`. The fixed prompt32/one-transform/no-replay configuration
and independently parsed main64 must agree. Before this join,
`authenticated_sampler` calls production `validate_retained_audit` against raw
metadata and accepted source pins. It remaps the exact retained
`/data/benign-audits/{sha}.json` reference into this physical cell's actual fuzzer
bind while retaining the original path and hash in audit evidence. It loads the
JSON container and hashes opaque pool/manifest/proof strings, never parsing
nested example payloads. Existing exact wire/header/RPC/source/model/base and
response metadata checks remain. Field6 stays opaque; full-request
`validate_candidate_route` is never called.

Rejected fits require false gate, exact quality reason, truthful trace, unchanged
CURRENT identity, full parameters **and full metadata**, unchanged catalog, no
raw acknowledgement, no matching physical-request publication and no receipt
for that exact publisher/request-source/request key. The receipt database is
hashed, opened read-only/query-only and checked unchanged. Missing/unreadable
database or schema means unverified failure. Unrelated prior receipts remain
valid and unchanged, including any prior receipt in CURRENT metadata. Accepted
fits retain the existing zero-violation rule and complete publication/receipt/
artifact/CURRENT chain.

`fit_runner` immediately persists its same existing `before=snapshot(item)`
return, then takes and persists the terminal snapshot once before audit. The
same two objects enter the audit; no extra snapshot RPC is added. Both RPCs use
the same auditor consumer ID. Full identity/parameters/metadata files are
exclusive and fsynced, with shape/finite/fingerprint validation. Phase, stage,
request, path and hash bind stage results. The first durable HALT also retains
snapshot references, including partial persistence hashes, before fallible work
extraction. A later audit or extractor failure cannot erase those references.
Historical RPC snapshots are unavailable and are never synthesized from catalogs.

The accepted method is unchanged: 18 fits, first6 then12, original order and
seeds3090/3091/3092, six isolated ORIGINAL stores/latest admitted CURRENT,
main64/full64-step Adam/eta.003/cap.05, existing parity, witness and hard gates.
All LLM work explicitly selects semantic `[4]` and asserts actual sole4 phases.
Genuine teachers/references remain in pilot01, with zero new teacher work.
Mechanics and admissions do not establish model quality or training benefit.

Static input pins derive predecessor194 inputs and30 harness pins plus current
root plan, halt acceptance and accepted repair package/acceptance. Future root
reuse/trust/catalog/storage/clock/release outputs stay late-bound and acyclic.
The inherited pure preparation generator is intentionally omitted: these pinned
static layouts are the reviewable artifact, and no new design phase is needed.

`test_integration.py` covers only new call sites, sampler authentication/remap and
negative paths, rejection receipt/full-metadata invariants, same-object/two-call
snapshot capture and failure evidence, and namespace/unchanged AST contracts.
It uses manufactured local fixtures and executes the exact pinned production
retained-validator function definition through an import-slot adapter to avoid
package startup. It does not import the complete application package or exercise
protobuf/model services. Accepted pure helper tests/scalar check, import/schema4/
optimizer/metadata suites and storage-package I/O evidence are reused unchanged.
Focused logs identify the exact checks run; no numerical readiness is claimed.

The unchanged storage correction keeps six distinct `/data` binds,
`FUZZ_CURRICULUM_STATE_PATH=/data/curriculum.sqlite3`, absent curriculum manifest
and default image import authority. Actual six-bind probes remain separately
root released and unrun here. The release sequence remains: core/critic/root
preflight acceptance; root genuine static reuse/trust; pure six-catalog bootstrap;
explicit catalog-bound six-bind storage authorization and root storage acceptance;
separate once-only7200s clock; root review and first6; review before remaining12.
Discover `clock` from `compose.clock.json` itself. Every startup, audit, review
and restart after clock creation is charged. No builds, pulls or installs occur.

This handoff freezes the core for read-only review. No actual execution tree,
services, resources, catalog bootstrap, storage probes, clock, model or RPC work
has been created. Root decides any later semantic-only development block.
