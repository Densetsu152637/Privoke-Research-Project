# Pilot04 root stage checklist

This is an unrun reference. Only root writes actual acceptance/trust/release files
in `protocol-review`; no stage is authorized by this package. Use the exact new
project `privoke-sr01-pilot05-20261012`, this directory as project directory, the
named generated Compose file, PowerShell7 `-NoProfile`, no builds or pulls, and
the new `protocol-review/sr01-pilot05-trust.env` where trust is required. Historical
pilot01, pilot02 and pilot03 stay HALTED and immutable, each with one attempted/zero audited completed/one unknown fit. Pilot04 remains HALTED with11 attempts/10 whole audits/2 accepted/8 rejected/1 unknown/7 undispatched and24 stopped services. No old namespace replay or teacher entrypoint exists here.

1. Root accepts stable `preflight-result.json`/`harness-pins.json` and writes
   `root-sr01-pilot05-preflight-acceptance.json` with task `SR01-PILOT05`.
   Root reviews `reference-reuse-proof.json`, exact old references/manifests/raw
   teachers and accepted import package. Root creates the new reuse acceptance
   using the exact profiles dictionary and installs only the three genuine SHA
   values in the new trust env, under keys
   `SR01_QUALITY_TRUSTED_MANIFEST_SHA256`,
   `SR01_BALANCED_TRUSTED_MANIFEST_SHA256`, and
   `SR01_EFFICIENT_TRUSTED_MANIFEST_SHA256`. Hash the actual new trust env into the
   reuse acceptance. Historical600 teacher rows/3 constructions are static
   provenance; pilot05 has zero new teacher work. Future releases are absent
   from static input pins, keeping the graph acyclic.

2. Root separately writes the pure bootstrap release from `release-schema.json`.
   Run only the `bootstrap` service with `compose.bootstrap.json`, new trust env,
   `run --rm --no-deps`. Its exact generated argv is
   `python -B /repo/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot05/fit_runner.py bootstrap --release /repo/evaluation/results/iterative_fuzzer_20261011/protocol-review/sr01-pilot05-bootstrap-release.json`.
   Network is none. It creates six ORIGINAL catalogs once without clock, service,
   model or RPC. Root reviews exact catalog tuples and writes the bootstrap
   acceptance; omit `absolute_clock_sha256` entirely from this pure record.

3. Root catalog acceptance explicitly sets `storage_preflight_authorized=true` and
   binds `storage_layout_sha256`. Run `storage.ps1` once under PowerShell7
   `-NoProfile`: it authorizes exact bootstrap/reuse/harness/input bindings,
   discovers the six check-only services, checks the accepted fuzzer image and
   requires an empty project. Each `run --rm --no-deps` retains its actual cell
   environment, cwd/UID, distinct writable `/data` and readonly sidecars, mounts
   the accepted package `/audit` RO, uses default image PYTHONPATH and no network.
   No model, RPC, clock or semantic call occurs. The accepted helper checks real
   config and durable scalar-only I/O, hashes/readbacks its four files, removes
   only verified fixtures and requires final empty storage. `storage_layout.py seal`
   binds all six stdout results, command exits, protocol/catalog/reuse/layout.
   Root reviews and writes `sr01-pilot05-storage-acceptance.json`; its exact hash
   is required by clock and both numerical releases. These outputs are late-bound
   and excluded from static input pins. Storage mechanics do not prove quality.

4. Root separately authorizes pure clock bookkeeping. Use `compose.clock.json`,
   same new project/directory/trust env, `run --rm --no-deps clock`. Exact argv:
   `python -B /repo/evaluation/results/iterative_fuzzer_20261011/sensitive-retention-pilot05/control.py start-clock --release /repo/evaluation/results/iterative_fuzzer_20261011/protocol-review/sr01-pilot05-clock-release.json`.
   No numerical operation occurs. The new7200s clock is created exclusively
   before application startup/model work and can never be reset or extended.
   It binds Linux boot, monotonic/wall deadlines and immutable1020/2520/300s
   reserves. Clock failure/HALT forbids retry and preserves its first cause.

5. Root reviews remaining time and writes a separate canary numerical release
   binding the actual clock/result plus accepted bootstrap/reuse/package/common
   six inputs. Run this directory's `stage.ps1 -Stage canary`. It discovers exact
   25-service layout, checks four image tags against accepted IDs, authorizes
   before startup, and starts the24 selected application services using
   `up -d --no-build --pull never --wait --wait-timeout 90`. Capture actual image
   and container IDs, then six parameter-only CURRENT identity RPCs. Fit dispatch
   is once per new `sr01-p05` ID at seed3090, explicit semantic `[4]`, with actual
   returned sole successful layer/phase/count/artifact assertions. No scoring
   warmup, partial fit or extra probe. The wrapper stops its selected24 services
   in `finally`, preserving stores/evidence/journals/receipts.

6. Root reviews genuine canary results, exact publication/receipt/CURRENT joins,
   parity, observed work/unknown counts and remaining clock feasibility; root
   writes canary acceptance. Only then may root write a separate remaining
   numerical release and invoke `stage.ps1 -Stage remaining`. This restarts the
   same cells and uses latest admitted CURRENT for seed3091 then3092. It requires
   real canary publication evidence. Known rejection preserves CURRENT; any
   unknown/HALT stops all further dispatch. No replay or old request ID/clock
   reuse. Root reviews final mechanics and cleanup; benefit remains unclaimed.

All stages require root-only parent/name/task/stage/expiry, six common hash
bindings and accepted package/preflight/reuse authority. Bootstrap has no clock;
clock requires accepted bootstrap plus actual six-bind storage acceptance and no prior startup/fit; both numerical stages
   require the exact single new clock. Every startup, readiness/RPC, fit/audit,
review and restart after clock creation consumes that clock. Do not change
method/data/threshold/seed choices or extend timing to obtain a witness.

Offline audit keeps field6 opaque and removes it before protobuf parsing. Never
call `validate_candidate_route` on the full request. Exact raw/header/source/
model/base/tensor metadata, lossless publication bounds, ack/ledger/SQLite receipt
and artifact/streamed CURRENT joins remain unchanged. First ORIGINAL hinge step1
parity must be present and pass. The later changed-CURRENT noninitial witness uses
the accepted all-row maximum sufficient threshold and same-step normalized ratio;
insufficient evidence stays unresolved with no extra inference. Planned ceilings
are separate from observed nonadditive units and partial lower bounds.

Retained accepted import regression already covers two schema4 positives and14
strict negatives. New preflight checks only integrated metric/sampler/rejection/snapshot
call sites and namespace/release boundaries, as specified in this directory's README. Accepted
four-role/defaultimport/schema4/optimizer/metadata checks are reused unchanged. Fuzzer has no Compose/test shared-path override;
its accepted image ENV supplies import authority. New teacher construction,
encoder/model work, RPC/channel/service/thread starts and actual clock creation
are guarded during preflight. No global Docker operations, resource removals,
downloads or production-source changes belong to this package.

Before any release, config_bindings authenticates the pilot05 plan, accepted strict config repair/source freeze/manifest and accepted actual runtime/source2/imageID. Every common release field in release-schema.json must match those values. The three other images and every non-authorized inherited source pin remain unchanged.
