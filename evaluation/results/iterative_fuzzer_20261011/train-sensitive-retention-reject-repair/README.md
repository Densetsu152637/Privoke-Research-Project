# SR01 rejection-audit repair

This new package repairs a future audit boundary. Production sources, optimizer,
retention hard gate, publication rules, images and old pilots remain unchanged.
Pilot03 stays HALTED: one attempt, zero audited terminal fits, one unknown. Its
31/153 reported retention violations remain a designed rejection condition.

`audit_helpers.py` exposes three narrow helpers. `join_metric_scopes` keeps every
physical response metric exact and permits only independently checked cycle
counts `new_examples=32.0` and `golden_examples=0.0`. Fixed accepted config, actual
64 presentations, one transform, and authenticated sampler audit must agree.
The future caller first validates the retained BC01 source audit using existing
`validate_retained_audit` and its accepted source/trust bindings; an arbitrary
caller mapping is not authenticated by this pure join. Replace only the old
whole-metric-map assertion, retaining exact request/response bytes, headers,
RPC/source/model/base and response metadata joins.

`prove_rejection_absence` supplements existing rejected-event checks. It requires
raw gate false, ack absent or serialized `None`, no matching physical-request
publication, and no exact updater receipt key. It opens an existing pinned
receipt database with `mode=ro`, sets `query_only`, queries the bound key and
confirms bytes unchanged. Missing DB/table refuses as unverified. It never opens
the writing `UpdateReceipts` owner. Other-request receipts are valid and retained.
The existing audit still verifies gate diagnostics/exact reason, truthful trace,
unchanged CURRENT identity/full parameters/metadata and catalog, and source/
execution/delta bindings. Accepted candidates still require zero violations and
their complete publication/receipt/artifact chain. For CURRENT metadata, only a
receipt for this exact physical request key is forbidden; prior accepted receipts
must survive unchanged.

`persist_parameter_snapshot` validates and exclusively writes a full existing
parameter-only RPC snapshot: identity, parameters and metadata, including any
prior receipt. It checks shape/finite values and the existing shared parameter
fingerprint, flushes/fsyncs the file, and fsyncs the directory where supported.
No RPC occurs in the helper. A NEW future `fit_runner` must persist its existing
`before=snapshot(item)` result immediately, and take its existing terminal
snapshot once, persist it, then audit those SAME objects. Bind request/phase and
snapshot hashes in the new run evidence. The helper cannot prove a manufactured
snapshot genuine. Never reconstruct old RPC snapshots from catalogs.

All future outputs belong to a NEW run/package. The old audit hardcodes
`HERE/execution/stages`; do not invoke it against halted pilot03. Retained pilot03
full pre/post RPC snapshots are unavailable, so this package checks only its
sealed scalar provenance/metric join. `check_sealed_scalar.py` reuses the pinned
pure response framing functions, never parses request wire, and decodes no guard,
example, tensor or trace safety payload. The retained sampler audit object is
independently bound to root-sealed evidence; its example-bearing strings remain
opaque. No historical outcome changes.

Run the manufactured focused tests with host stdlib Python (`-B` and this package
as unittest discovery directory). They use package-local scratch, no model,
encoder, gradient, RPC, Docker, application, thread or real pilot clock. The tiny
tensor lists are manufactured shape/fingerprint fixtures, not model construction.
Run the scalar check once and retain its new-package output. Neither check is a
numerical canary, full old-fit audit or evidence of training benefit. Root owns
acceptance and every subsequent integration/numerical release.
