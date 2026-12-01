# SR01 durable-storage preflight repair

This isolated package changes future fuzzer environment wiring only:
`FUZZ_CURRICULUM_STATE_PATH=/data/curriculum.sqlite3`. The existing
`PRIVOKE_FUZZER_DUMP_DIR=/data` and distinct writable cell binds stay in place;
`FUZZ_CURRICULUM_MANIFEST_PATH` stays absent. A state path alone does not enable
fixed-curriculum sampling. Its parent places diagnostics at
`/data/gate-diagnostics`, matching the existing offline reader.

Root accepted diagnosis SHA
`d3fd1675220bc26ce434923eae9e700e232bb5900f5044b38389b441331b11c6`
and repair plan SHA
`a44c9c005600c7ac1bf98dcf11f74e377775f84c965fbc7c25286fcd5a0ce365`.
Owner: Implementer leaf `/root/train_coverage_diagnosis`; manager, acceptance and
resource cleanup owner `/root`. Existing dirty `feat/dev-testing` checkout at
`250780ae13fd2687c7deae1b99a4c065d6d6ae64`; no descendants or Git mutations.
Only this package is writable. Halted pilots and historical packages/docs are RO.

`wiring.py` provides the exact in-memory correction for a future six-cell Compose
model. `prepare.py` creates only isolated no-model preflight Compose files from
the frozen pilot02 role environments. Old and corrected runs use the same six
fixture binds; corrected overrides add only the one state variable. Actual
readonly authenticated sidecar mounts are retained. These are storage fixtures,
not a fresh experiment, trust installation or pilot restart.

`storage_preflight.py` imports the actual default fuzzer entrypoint without
starting its main function, then calls production `FuzzerConfig.from_env` and
real diagnostic, reservation and atomic-cycle persistence helpers. No test
PYTHONPATH is supplied: the accepted image provides its existing import path.
The old layout must produce the exact missing-storage diagnostic refusal. The
corrected layout must demonstrate UID10001 create/fsync/rename/readback,
diagnostic/reservation idempotence and conflict rejection, and cycle persistence.
Payloads are manufactured scalar-only fixtures without optimizer or guard wire;
they prove config and I/O, not a valid numerical update or semantic execution.
Cycle records deliberately use their existing atomic replacement contract;
conflict refusal belongs to diagnostics and reservations, not that mutable record.

`run.ps1` uses the single project `privoke-sr01-storage-preflight-20261012`,
ordered Compose files and accepted image ID pinned in `inputs.json`. Networking
is disabled, rootfs read-only, UID10001, no pulls/builds/services/dependencies.
Models, encoder/backend, gradients, scoring, RPC/channel/server/thread starts and
real Python clock APIs are guarded. Clock shims are deterministic fixture-only
values; no pilot clock exists here. Original and corrected stdout/exit evidence
is retained. Scratch fixtures are preserved as bounded manufactured JSON evidence
and hashes before removing only the resolved package-local scratch tree.

Next-manager integration: apply `apply_fuzzer_storage` when constructing a NEW
pilot Compose model, then run the reusable storage preflight against each actual
newly owned, initially empty fuzzer `/data` bind before any clock/service/model
release. Preserve authentic readonly
sidecars and the exact accepted image/import authority. Never apply this package
to a halted pilot, reuse a physical request, or turn fixture hashes into trust pins.

For that future preflight, a check-only Compose override must retain the actual
six role environments, UID, cwd, images and cell data/readonly sidecar mounts;
mount this package read-only at `/audit`, select `network_mode: none`, remove
application healthchecks/dependencies, and replace only the entrypoint with
`["python", "-B", "/audit/storage_preflight.py"]`. Invoke each resolved service
with command arguments `[actual_cell_name, "corrected"]` using `run --rm
--no-deps`. Do not supply a test PYTHONPATH. `/audit/inputs.json` supplies accepted
production source hashes, not future trust values. The probe rejects a nonempty
bind, checks real config and state-parent alignment, removes only its own
verified fixture files, and requires the same bind to be empty before returning.
Retain its stdout and exit status before starting any separately authorized
application. The future manager must additionally bind and authenticate its own
reference/trust inputs; this I/O probe does not authenticate them.

Validation completed in the isolated package project: all six old layouts
reproduced the exact missing-state refusal; all six corrected layouts passed.
Each corrected run observed five fsync calls and four atomic replacements across
the generic writability probe and real persistence helpers. The gate writer uses
its existing replace contract and does not itself fsync; the cycle helper fsyncs
both the temporary file and parent. Four fixture files per cell were read back,
hashed in retained stdout, then removed; every cell bind was empty afterward.
All 18 recorded Docker commands exited zero, and project state was empty before
and after. The accepted image ID stayed unchanged. No recovery attempts occurred.

No production source/image/math/data/threshold/default or existing documentation
changes. No actual model, encoder, prediction, gradient, fit, RPC/application
service, guard decoding, numerical parity or quality/performance claim. Root
alone accepts this package and authorizes any later experiment.
