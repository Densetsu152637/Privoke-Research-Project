# In-house study controller handoff v1

Objective: additive executable root-operated fixed eight-arm controller. Code is frozen; no real study, data, catalogue, RPC, Docker or network operations were performed by this worker.

Revision: `a93f8d6f30a581cbbb5a42e3e029925c750862d8` on `codex/in-house-study-controller`, clean, base `7029a937b2e10c9c1315762610224e0e24a08a58`. Worktree: `D:/Git Worktrees/in-house-training-status/Privoke-Research-Project`. Only the four paths below changed; prior evidence branch is preserved.

## Interfaces and trust

CLI: `python evaluation/run-in-house-study.py --inputs INPUTS.json --inputs-sha256 RAW_SHA --test-release SEALED_RELEASE.json --output evaluation/results/FRESH_RUN_NONCE`.

The closed inputs schema is: schema_version, programme, source_revision, controller_sha256, cli_sha256, compose_sha256, images, effective_configuration, source_hashes, control_binding_sha256, original, s0, s0_job_receipt, prior_catalog, fits, datasets, test_metadata, test_release_sha256, trainer_contract_sha256, compatibility. Programme/original/S0/compatibility and each FitInputs expected reference use `{file,sha256}` hash-before-decode. Actual checkpoint bytes are approved exports; RAW, artifact checksum, float32 parameter fingerprint and JSON claim hashes are distinct.

Images cover client-runtime, model-streaming-service, param-update-service, evaluator and training. Actual detached jobs check immutable `.Image`, ID, command, service label, resources, mount destinations/read-only flags and exact named-volume names. Named terminal receipts include request SHA, actual ID/image, exit/log hashes. Timeout never proves terminal and never causes automatic restart. Accepted external compatibility jobs remain in subsequent quiescence checks. Compatibility is an externally RAW-pinned root-accepted receipt with exact six identity/probe/removal coverage, actual named job/request/receipt references and before/after RAW4 plus six absence commitments. It is not a boolean grant.

Train descriptors contain only `{volume,file,sha256}` for train.jsonl and training-manifest.json on one flat train volume, plus host metadata-only expected FitInputs. Validation/fixtures descriptors contain `{volume,file,sha256,keys_sha256,rows}` with validation.jsonl/2000 and fixtures.jsonl/48. Three volume names must be distinct. No prep pool, labels, maps, original locked data, or test locator is mounted into fits. Original train prefix is inside train.jsonl and independently checked by A; no separate original-train file is required.

Release closed schema: schema_version, kind=new-prospective-reserved-test-release-v1, programme_sha256, test_metadata, dataset. Dataset is `{volume,file=reserved-test.jsonl,sha256}`; its volume must differ from train/validation/fixture volumes. Release content and test volume name are consumed only after actual private B barrier reconstruction, 48 binding-summary joins, source/image/catalogue controls and actual named-job quiescence. B reconstructs the full private barrier again before opening each test view; host metadata is not substituted for RAW authentication.

Public API: `validate_inputs`, `validate_compatibility`, `Controller.run`, `DockerBackend.job`, `fit`, `phase`, `capture_metadata`, `capture_dataset`, `read_catalog`, `mutate`, `probe`, `probe_absence`, `quiescent`, `run_study`. The backend runner injection is the synthetic seam; actual backend uses subprocess argv, never shell interpolation. Private helper modes are closed capture-data/capture-metadata/read-fit/read-phase; require POSIX and PRIVOKE_EVAL_IN_CONTAINER=true and source/global attestation before request decode.

## Sequence and isolation

RAW4 exact backups plus six required prior absences precede catalogue mutation. Seven isolated fits produce S1 plus six scratch epochs1..5; S0 is the externally pinned original sparse checkpoint. Complete32 inventory is verified before32 live validation collections. All8 choices freeze before8 reruns and8 complete fixture collections. Any ineligible/missing/failed arm stops the programme before test. Successful private B barrier precedes release,8 once-only test collections and paired aggregate endpoint. Fixed7832/5epochs/2450steps/last8, seed, C1 and thresholds/policy remain unchanged.

Fresh private Docker evidence and fit-output volumes are task-labelled and retained, including failures. B's raw RPC frames, labels and rows remain inside evidence volume. Host exports only closed identities/digests/aggregate metadata and validated checkpoint weights. Private roots are0700/files0600. A bounded initializer hashes exact train inventory before changing permissions on only those files/directory and a fresh empty fit volume; train user65534, trainRO, outputRW, no ports/network,4CPU/4GiB/2h observation bound. No broad chown or ownership-return. Training subprocess output is suppressed from host; its failed manifest/output remains in retained private volume.

Catalogue admin uses fixed10 IDs/paths, atomic fsynced writes and expected-old-hash/absence CAS. No latest promotion. Original/S0/S1 same-ID switching is explicit. Intended publication hash is recorded before launch. Unknown handles block every later write/restore. Restore exact RAW4; delete only six prior-absent task-created files with last-owned-hash CAS, then typed Go/runtime absence. Foreign collisions remain untouched. Primary failures survive restoration errors. Serving services are neither rebuilt nor restarted. Actual typed Go/runtime identity probes follow every installation and verify restored prior pairs; source/config/images remain frozen.

## Checks and remaining gates

Host: `python -m unittest discover -s evaluation/tests -p test_in_house_study_controller.py` ran25 tests,25PASS,0skip,31.296s. Synthetic actual sequence covers RAW4/absence6, same-ID switching, incomplete32, ineligible arm, fixture loss, test-open ordering, unknown fit/admin/reader/restore, CAS collision, failed absence, output reuse and controls drift. Actual backend builders are exercised for train-only volume initialization, private evidence command/mounts, wrong named-volume identity, terminal images/logs and timeout behavior. Metadata whitelist rejects private fields. Strict UTF8/compile3, compiled admin/probe/initializer/fit/evidence scripts, defining-module globals attestation, staged diff-check passed.

UNRUN: actual Linux permissions/helper execution, generated-wire/live Go/runtime/catalogue probes, actual Compose merged model/image source inventory, Docker job/volume lifecycle, fixed data/provenance/compatibility receipt and real training/scoring. Root owns those checks after independent source review. No actual programme/allocation/review/test-release hashes or results were manufactured. Execution stays fail-closed without externally pinned inputs and real compatibility receipt. Future allocation exporter must produce the agreed flat separate volumes; image source freeze must include the new controller/CLI/Compose and accepted A/B implementations. This code does not authorize a fit/test or default promotion. Professor confirmation is explicitly pending.

Actual token telemetry is unavailable.

## Source commitments

```json
{
  "evaluation/privoke_eval/in_house_study_controller.py": {
    "raw_sha256": "d4cd02990ca3e73a5395b4fcd1fd43645d296290ac213edd91faef78b1ab021c",
    "canonical_lf_sha256": "50a8aba2ca926ecba14331e81d2bab86c48a903502b5b411e922a6b8c6c7e531"
  },
  "evaluation/run-in-house-study.py": {
    "raw_sha256": "0fd987ad786049d2038573951a21b4246e8627a35f452e23484c10a72e18647a",
    "canonical_lf_sha256": "0fd987ad786049d2038573951a21b4246e8627a35f452e23484c10a72e18647a"
  },
  "evaluation/tests/test_in_house_study_controller.py": {
    "raw_sha256": "f0af7271ec1a20728734c119980c91f8672ef159210f41c7488a17ee966ddb3b",
    "canonical_lf_sha256": "622d5f7e90a07de2df654a6e8db7fdc683ea8b391d40ca17f22e5e746a09e7bf"
  },
  "evaluation/compose.in-house-study.yml": {
    "raw_sha256": "ca4d9279941ef176f023e76185eb4720dddf736f9428ded918c72757d111942e",
    "canonical_lf_sha256": "c9f9eba4fa313b2a7b69971844e3fb23202ea6913c7d3d6d2846ea930fb240c5"
  }
}
```
