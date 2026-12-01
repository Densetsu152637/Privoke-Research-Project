# In-house blind-review preparation: operator plan (unexecuted)

Status: **operator plan only; no preflight or preparation was run.** The current [study plan](../../../docs/in-house-transformer-study-plan.md) explicitly says `DRAFT` and says it is not permission to prepare review packages, fit, install models, or score test data. The in-house source currently pins that draft's canonical-LF digest (`2dcaa5f98e3f8075bc11c7a2025b7e6e853a860819b9123f8fd319851b3dacbd`); that code check is not acceptance of the plan. Root must first resolve the study-plan acceptance/freeze gate and confirm this bounded preparation is authorized. This note does not authorize even the preflight.

This package maps the exact current inputs, source pin manifest, and two-stage CLI for root review. It does not create a wrapper or Compose overlay and does not read the private add-on volume, source Parquet contents, protected-key lists, fixture examples, package outputs, or final/model artifacts.

## Source and execution identity

- Main checkout observed: `feat/dev-testing`, `HEAD 7029a937b2e10c9c1315762610224e0e24a08a58`, clean. The root must recheck exact revision, clean status, and all pinned file hashes immediately before any later run.
- Evaluator image required by current root evidence: `sha256:2bf32e1dd5ba86d33f69654191953eb4487118cb0ee62a0226beaa43fdbffd47`; root must independently confirm this exact local image before use. Do not build, pull, or substitute an image.
- Dataset source pin is `roei-ar/AdvPIIBench`, revision `02741d9f99a91b8fdcf48f4316a2c73be7a7449a`, expected 104,728 rows and Parquet SHA256 `e97f6a32132e7fa058919798c030fca54aaad3318c47954d281717a435bfeb69`. Source audit metadata says `dataset_row_buffers_read: 0`; the preparation preflight re-hashes the captured Parquet bytes but does not decode it. The actual preparation stage opens it and scans every row.
- The current code contract requires study-plan LF SHA `2dcaa5f98e3f8075bc11c7a2025b7e6e853a860819b9123f8fd319851b3dacbd`, preparation design SHA `b482e355f0689b319fd6f3ba2a69e02e0589f149a7483977526a2f45b3f0f3b0`, and allocator addendum SHA `a413c922d2f710f1e47e5013d42373bc42e1e695db34ed8844e1509c9402cc63`. These code constants do not supersede the DRAFT gate above.

## Twelve captured input roles

The CLI uses exactly these twelve roles (`_INPUT_ROLES`) and checks every raw byte SHA before parsing. Host paths below are supplied as individual read-only mounts in a later operator overlay; container targets are distinct file names under the already-mounted `/workspace/evaluation` directory. The existing fixture add-on remains in its named Docker volume and is mounted read-only at `/fixture-addon`.

| Role | Host source | Container CLI path | Expected raw SHA256 |
| --- | --- | --- | --- |
| `parquet` | `evaluation/results/advpii_download_20261004_v1/source.parquet` | `/workspace/evaluation/operator-source.parquet` | `e97f6a32132e7fa058919798c030fca54aaad3318c47954d281717a435bfeb69` |
| `source_audit` | `evaluation/results/goal_audit_20261004/advpii-source-audit-v1/manifest.json` | `/workspace/evaluation/operator-source-audit.json` | `c6506b40c8c5f94d4c8634f0cb212cf1de5cb10a91bf924c059eacdbd85d2e3b` |
| `protocol` | `evaluation/results/advpii_support_20261004_v1/protocol.md` | `/workspace/evaluation/operator-protocol.md` | `3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf` |
| `rubric` | `evaluation/results/advpii_support_20261004_v1/rubric.json` | `/workspace/evaluation/operator-rubric.json` | `203f37b4c77789a0f9c0838905954b9e1b76acf4f7906ab7717849e94616fcd7` |
| `protected_union` | `evaluation/results/clean_augmentation_protected_20261004_v1/protected-union.json` | `/workspace/evaluation/operator-protected-union.json` | `903530a2eeebe2a6bf3594fce1799a860f24e7e5a52452da9d3cc3011da8cf12` |
| `protection_receipt` | `evaluation/results/clean_augmentation_protected_20261004_v1/manifest.json` | `/workspace/evaluation/operator-protection-receipt.json` | `4dfcee432fdaef6243c9d0bf3d521453dc2e6c7190a32e10a5f8f502df9b37f7` |
| `pin_manifest` | root-generated `evaluation/results/goal_audit_20261004/in-house-review-preparation-inputs-v1/pin-manifest.json` described below | `/workspace/evaluation/operator-pin-manifest.json` | `6468dc911cd774e790764e2e6b0007b2f91a1ca5eae763192d927b0950f79dc1` |
| `fixture` | `evaluation/fixtures/contextual-cascade-regressions.jsonl` | `/workspace/evaluation/operator-fixture.jsonl` | `6f6d0089dae90025e34ddc64e96bc5508ed53f9b0f18e17bdd10e27676c1443c` |
| `fixture_rubric` | `paper/research/contextual-cascade-rubric.md` | `/workspace/evaluation/operator-fixture-rubric.md` | `1efb219ab17848ad4d64d3e456ea89e71534c5e7e2aaa58cc08f7bd363d1957a` |
| `fixture_review` | `paper/research/contextual-cascade-fixture-review.json` | `/workspace/evaluation/operator-fixture-review.json` | `27ad3e81d3bd4752a465f9cd98b46762cb0492b0f23343a1a217d1eb811fd426` |
| `addon_artifact` | private volume `privoke-research-fixture-private-20261004-v1`, `contextual-fixture-addon-v1/contextual-fixture-addon.json` | `/fixture-addon/contextual-fixture-addon-v1/contextual-fixture-addon.json` | `285e46a558e16106c557fd558c24f96e5549554dbe1781d2d249c7bdf22d7c62` |
| `addon_receipt` | same private volume, `contextual-fixture-addon-v1/contextual-fixture-addon-receipt.json` | `/fixture-addon/contextual-fixture-addon-v1/contextual-fixture-addon-receipt.json` | `de67dced80cd134015162c61624dea2aec2a890f465eb5cf97daa73fa90ca248` |

The fixture and fixture-rubric input raw commitments are the original Windows bytes. The I/O layer canonicalizes CRLF to LF only for those two roles before semantic validation and records both raw and consumed digests. The review JSON and all other inputs remain byte-exact. The support-copy protocol and rubric are already canonical LF; their raw SHA therefore equals the canonical-LF SHA.

Before constructing any command, root should confirm all twelve paths are regular non-reparse files, actual raw hashes match this table, the private add-on volume still independently verifies as read-only, and the pin file below matches its exact bytes. The private artifact itself must never be copied to the host, decoded, or printed.

## Exact code pin manifest

The current I/O contract has eleven execution-code roles. Their hashes were computed from the checkout bytes and from the same bytes with CRLF normalized to LF. The fixed manifest schema is `schema_version: 1`, `kind: "privoke-in-house-review-code-pins-v1"`, `source_revision`, and `files`; each file entry contains exactly `path`, `raw_sha256`, and `canonical_lf_sha256`. Serialize as UTF-8 compact JSON with sorted keys, `ensure_ascii=false`, no NaN, and **no trailing newline**. For the current clean root revision, that exact manifest hashes to `6468dc911cd774e790764e2e6b0007b2f91a1ca5eae763192d927b0950f79dc1`.

| Role | Repository path | Raw SHA256 | Canonical-LF SHA256 |
| --- | --- | --- | --- |
| parser | `evaluation/privoke_eval/advpii_native.py` | `8c3747a6bfc11befbd1e47d47c21b03c10cfbd3f98e94da36709b97af6478380` | `e2f320a0bcdf1fecf818407a9e4d658ee762c6a3e3e1571d35553273e54a17e5` |
| structure | `evaluation/privoke_eval/advpii_structure.py` | `2e3b69a22705084cf683ac892428601336967ffb93a0891877ac15c4f4f56083` | `a0488561541581497a9f22cb4bb1406894bb9b04c86fb41c22a71a4fd0786908` |
| grouping | `evaluation/privoke_eval/clean_augmentation_grouping.py` | `418da6aeea199a0ead94b39a623f278697d5a3b5cfe104c0e8c058438aaf4fa6` | `f6224182c32c1437e7380f33cf382d1f77f36705a6542a3bced4c350626a3e44` |
| review helper | `evaluation/privoke_eval/advpii_review.py` | `2ad7754fd422dbb1a6eb28dbf75397bc610444394a7401ed80068afbfa551574` | `e77d263d1b520996a27a272a88376ba1c618d17aead824b88de7b1e22cdbc726` |
| protection core | `evaluation/privoke_eval/clean_augmentation_protection.py` | `7664ae91a5525de054547ee6921c4cfdfbaf2ac1440ef401767cfd48f8fbeb99` | `184ce9e8bf0394e70afada1aacebd562711146205c599ea6b79dbcf5749c2303` |
| protection I/O | `evaluation/privoke_eval/clean_augmentation_protection_io.py` | `6e08ec636dfe99712154c33ae527330ec4e4e5af0cd62cb7eede57e158ea31f8` | `1fb8027c13fc3728d69b8f515e2ba6198299f5c4581e63fdd2a7ce62e219df12` |
| fixture validator | `evaluation/privoke_eval/contextual_fixture_protection.py` | `6b4917a2b0ab3d3ad7c2a823e72a995a730ca73c4242c58d7d30a5e6cbd75d9c` | `3baff360760b10de3d989f9cc88f82828c1200681c9cdb3dda22c5ec8abeabee` |
| normalizer | `shared/python/privoke_model/training_data.py` | `1bdeeff73310808a3468eb54f6d94a16a008b02e027ba3f9d749602636024f0b` | `c74d687c134b48825a2821663f322e3d77e18c46f8db51282b810f9cccf5c578` |
| in-house binding | `evaluation/privoke_eval/in_house_advpii_review.py` | `05cec566094d5de8db41c205b8d523e165536b60f7bbdf4aab1f3e279ff35793` | `9e53b93a3782da024c0941a7a91a6328a35b2697225f91f5f099aba9c6ae751c` |
| in-house I/O | `evaluation/privoke_eval/in_house_advpii_review_io.py` | `c2eeff4cf3c22ecd49e65c0b042ee43199c3d8059d3b018432bd5ed682cf7d1c` | `7175b989235cca208b93cecaba9807deb01383b0a256b3621e379acc07afa185` |
| CLI | `evaluation/prepare-in-house-advpii-review.py` | `e17da5ab0a6c13c5ddfe5ea081c09e3df4acd1d25c915eaad8474902649a38e8` | `560804be70d07266e903095ece6dca0bcf8db0820377045587df6de5d5b94d05` |

The add-on helper map passed separately to the CLI is exactly `grouping=418da6aeea199a0ead94b39a623f278697d5a3b5cfe104c0e8c058438aaf4fa6`, `normalizer=1bdeeff73310808a3468eb54f6d94a16a008b02e027ba3f9d749602636024f0b`, and `fixture_validator=6b4917a2b0ab3d3ad7c2a823e72a995a730ca73c4242c58d7d30a5e6cbd75d9c`. The add-on producer revision is `b9f14c91c1293936b13e6c6f018e574b7bb76211`.

## Proposed isolated container layout

Use the existing ordered base files `docker-compose.yml` then `evaluation/compose.tests.yml`, followed by a **new root-reviewed private-preparation overlay**. The overlay should select only `evaluation-tests`, pin its image to the full SHA above, set `network_mode: none`, `read_only: true`, drop all capabilities, set `no-new-privileges`, and provide a bounded `/tmp` tmpfs (at most 128 MiB; the I/O layer creates private snapshots there). No dependency services, ports, browser, model, catalog, source-dataset container, or host process is needed.

Keep the existing evaluation source mounted read-only at `/workspace/evaluation` and add only `shared` read-only at `/workspace/shared`; the image’s `/workspace` is `source_root`. Do not mount the whole repository, which would unnecessarily expose model/artifact trees. Replace the base host `evaluation/results` mount with a fresh, uniquely named private results volume mounted read-write at `/workspace/evaluation/results` with `volume.nocopy: true`. This is needed because the CLI insists that its output be a fresh direct child of `source_root/evaluation/results`; the result volume must not hydrate from host results. Mount the already verified add-on volume read-only at `/fixture-addon` with `nocopy: true`. Bind the nine non-addon data/support files and the generated pin manifest (ten inputs total) read-only to the distinct `/workspace/evaluation/operator-*` targets in the input table. Root must inspect the actual merged mounts before use: the results target must resolve only to the new output volume, every host input must be read-only, and the add-on volume must be read-only. If Compose retains the base host results bind, or any target/source differs, stop.

A later overlay can follow this reviewed mount shape (it is a specification, not a file created by this worker). Each `source` is relative to the fixed Compose project directory; file mounts are read-only and `create_host_path: false`. `evaluation-tests` should retain the base service command/build metadata but pin `image` to the reviewed digest and replace the results target as shown. Root must inspect the resolved Compose configuration and actual container mounts because the base files already define host binds at both `/workspace/evaluation` and `/workspace/evaluation/results`.

```yaml
services:
  evaluation-tests:
    image: "sha256:2bf32e1dd5ba86d33f69654191953eb4487118cb0ee62a0226beaa43fdbffd47"
    read_only: true
    network_mode: none
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=128m"]
    volumes:
      - type: bind
        source: evaluation
        target: /workspace/evaluation
        read_only: true
        bind: {create_host_path: false}
      - type: bind
        source: shared
        target: /workspace/shared
        read_only: true
        bind: {create_host_path: false}
      - type: volume
        source: private-results
        target: /workspace/evaluation/results
        volume: {nocopy: true}
      - type: volume
        source: fixture-addon
        target: /fixture-addon
        read_only: true
        volume: {nocopy: true}
      - {type: bind, source: evaluation/results/advpii_download_20261004_v1/source.parquet, target: /workspace/evaluation/operator-source.parquet, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: evaluation/results/goal_audit_20261004/advpii-source-audit-v1/manifest.json, target: /workspace/evaluation/operator-source-audit.json, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: evaluation/results/advpii_support_20261004_v1/protocol.md, target: /workspace/evaluation/operator-protocol.md, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: evaluation/results/advpii_support_20261004_v1/rubric.json, target: /workspace/evaluation/operator-rubric.json, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: evaluation/results/clean_augmentation_protected_20261004_v1/protected-union.json, target: /workspace/evaluation/operator-protected-union.json, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: evaluation/results/clean_augmentation_protected_20261004_v1/manifest.json, target: /workspace/evaluation/operator-protection-receipt.json, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: evaluation/results/goal_audit_20261004/in-house-review-preparation-inputs-v1/pin-manifest.json, target: /workspace/evaluation/operator-pin-manifest.json, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: evaluation/fixtures/contextual-cascade-regressions.jsonl, target: /workspace/evaluation/operator-fixture.jsonl, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: paper/research/contextual-cascade-rubric.md, target: /workspace/evaluation/operator-fixture-rubric.md, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: paper/research/contextual-cascade-fixture-review.json, target: /workspace/evaluation/operator-fixture-review.json, read_only: true, bind: {create_host_path: false}}
volumes:
  private-results:
    name: privoke-in-house-review-preparation-20261004-v1
  fixture-addon:
    external: true
    name: privoke-research-fixture-private-20261004-v1
```

The add-on artifact and receipt are intentionally not separate bind mounts: the only approved source is the existing private named volume. The pin manifest is generated by root from the exact serialization above before Compose resolves the overlay.

Use one fixed Compose project identity for both stages and root preflight: `--project-directory D:/Git Repositories/Privoke-Research-Project -p privoke-inhouse-preparation-20261004`. Confirm output volume `privoke-in-house-review-preparation-20261004-v1` and retained container names `in-house-protection-preflight-v1` and `in-house-review-preparation-v1` are absent before the first stage. Do not include `--build`; the installed Compose CLI rejects `run --no-build`. Use `--pull never` and preserve completed containers/logs. Root should independently inspect actual container/image/mount identities and status after each run. A fresh uniquely named output volume is required for any later accepted rerun; never retry into an existing volume or output child.

## Two-stage root sequence (not authorized to execute by this plan)

Both invocations use the same frozen 12 input mounts, raw input hashes, pin-manifest bytes/hash, eleven raw execution-code pins, source revision, helper pins, and design digests. Use `python -B` to avoid bytecode writes. Input raw hash flags are the twelve exact `ROLE=SHA256` entries from the table above. Execution-code flags are the eleven role/raw-hash pairs above. `--source-root /workspace` and `--results-root /workspace/evaluation/results` bind the verifier and private-output boundary to the mounted checkout/results volume.

```powershell
$Compose = @(
  '-f','docker-compose.yml',
  '-f','evaluation/compose.tests.yml',
  '-f','evaluation/results/goal_audit_20261004/compose.in-house-review-private-v1.yml'
)
$Identity = @('--project-directory','D:/Git Repositories/Privoke-Research-Project',
              '-p','privoke-inhouse-preparation-20261004')
$InputPins = @(
  'parquet=e97f6a32132e7fa058919798c030fca54aaad3318c47954d281717a435bfeb69',
  'source_audit=c6506b40c8c5f94d4c8634f0cb212cf1de5cb10a91bf924c059eacdbd85d2e3b',
  'protocol=3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf',
  'rubric=203f37b4c77789a0f9c0838905954b9e1b76acf4f7906ab7717849e94616fcd7',
  'protected_union=903530a2eeebe2a6bf3594fce1799a860f24e7e5a52452da9d3cc3011da8cf12',
  'protection_receipt=4dfcee432fdaef6243c9d0bf3d521453dc2e6c7190a32e10a5f8f502df9b37f7',
  'pin_manifest=6468dc911cd774e790764e2e6b0007b2f91a1ca5eae763192d927b0950f79dc1',
  'fixture=6f6d0089dae90025e34ddc64e96bc5508ed53f9b0f18e17bdd10e27676c1443c',
  'fixture_rubric=1efb219ab17848ad4d64d3e456ea89e71534c5e7e2aaa58cc08f7bd363d1957a',
  'fixture_review=27ad3e81d3bd4752a465f9cd98b46762cb0492b0f23343a1a217d1eb811fd426',
  'addon_artifact=285e46a558e16106c557fd558c24f96e5549554dbe1781d2d249c7bdf22d7c62',
  'addon_receipt=de67dced80cd134015162c61624dea2aec2a890f465eb5cf97daa73fa90ca248'
)
$CodePins = @(
  'parser=8c3747a6bfc11befbd1e47d47c21b03c10cfbd3f98e94da36709b97af6478380',
  'structure=2e3b69a22705084cf683ac892428601336967ffb93a0891877ac15c4f4f56083',
  'grouping=418da6aeea199a0ead94b39a623f278697d5a3b5cfe104c0e8c058438aaf4fa6',
  'review_helper=2ad7754fd422dbb1a6eb28dbf75397bc610444394a7401ed80068afbfa551574',
  'protection_core=7664ae91a5525de054547ee6921c4cfdfbaf2ac1440ef401767cfd48f8fbeb99',
  'protection_io=6e08ec636dfe99712154c33ae527330ec4e4e5af0cd62cb7eede57e158ea31f8',
  'fixture_validator=6b4917a2b0ab3d3ad7c2a823e72a995a730ca73c4242c58d7d30a5e6cbd75d9c',
  'normalizer=1bdeeff73310808a3468eb54f6d94a16a008b02e027ba3f9d749602636024f0b',
  'in_house_review=05cec566094d5de8db41c205b8d523e165536b60f7bbdf4aab1f3e279ff35793',
  'in_house_review_io=c2eeff4cf3c22ecd49e65c0b042ee43199c3d8059d3b018432bd5ed682cf7d1c',
  'cli=e17da5ab0a6c13c5ddfe5ea081c09e3df4acd1d25c915eaad8474902649a38e8'
)
$AddonPins = @(
  'grouping=418da6aeea199a0ead94b39a623f278697d5a3b5cfe104c0e8c058438aaf4fa6',
  'normalizer=1bdeeff73310808a3468eb54f6d94a16a008b02e027ba3f9d749602636024f0b',
  'fixture_validator=6b4917a2b0ab3d3ad7c2a823e72a995a730ca73c4242c58d7d30a5e6cbd75d9c'
)
$Common = @(
  '--parquet','/workspace/evaluation/operator-source.parquet',
  '--source-audit','/workspace/evaluation/operator-source-audit.json',
  '--protocol','/workspace/evaluation/operator-protocol.md',
  '--rubric','/workspace/evaluation/operator-rubric.json',
  '--protected-union','/workspace/evaluation/operator-protected-union.json',
  '--protection-receipt','/workspace/evaluation/operator-protection-receipt.json',
  '--pin-manifest','/workspace/evaluation/operator-pin-manifest.json',
  '--fixture','/workspace/evaluation/operator-fixture.jsonl',
  '--fixture-rubric','/workspace/evaluation/operator-fixture-rubric.md',
  '--fixture-review','/workspace/evaluation/operator-fixture-review.json',
  '--addon-artifact','/fixture-addon/contextual-fixture-addon-v1/contextual-fixture-addon.json',
  '--addon-receipt','/fixture-addon/contextual-fixture-addon-v1/contextual-fixture-addon-receipt.json',
  '--source-root','/workspace', '--results-root','/workspace/evaluation/results',
  '--output','/workspace/evaluation/results/in-house-review-preparation-v1',
  '--source-revision','7029a937b2e10c9c1315762610224e0e24a08a58',
  '--pin-manifest-sha256','6468dc911cd774e790764e2e6b0007b2f91a1ca5eae763192d927b0950f79dc1',
  '--historical-receipt-sha256','4dfcee432fdaef6243c9d0bf3d521453dc2e6c7190a32e10a5f8f502df9b37f7',
  '--addon-receipt-sha256','de67dced80cd134015162c61624dea2aec2a890f465eb5cf97daa73fa90ca248',
  '--addon-producer-revision','b9f14c91c1293936b13e6c6f018e574b7bb76211',
  '--study-plan-lf-sha256','2dcaa5f98e3f8075bc11c7a2025b7e6e853a860819b9123f8fd319851b3dacbd',
  '--preparation-design-sha256','b482e355f0689b319fd6f3ba2a69e02e0589f149a7483977526a2f45b3f0f3b0',
  '--allocator-design-sha256','a413c922d2f710f1e47e5013d42373bc42e1e695db34ed8844e1509c9402cc63'
)
foreach ($pin in $InputPins) { $Common += @('--input-sha256',$pin) }
foreach ($pin in $CodePins) { $Common += @('--execution-code-sha256',$pin) }
foreach ($pin in $AddonPins) { $Common += @('--addon-helper-sha256',$pin) }
# Stage 1 only validates/captures all twelve inputs, code pins, and protection bindings;
# it hashes the Parquet bytes but does not open or decode Parquet rows.
# docker compose @Identity @Compose run --name in-house-protection-preflight-v1 --no-deps -T --pull never evaluation-tests python -B /workspace/evaluation/prepare-in-house-advpii-review.py --stage protection-preflight @Common
# Root freezes the returned bindings AND the complete twelve-input and eleven-code hash maps
# in a separate metadata-only receipt before stage 2. If any pin/source/input/image/mount
# changes, stop rather than refreshing a value.
# Stage 2 passes that exact frozen binding JSON as --expected-protection-bindings-json.
# docker compose @Identity @Compose run --name in-house-review-preparation-v1 --no-deps -T --pull never evaluation-tests python -B /workspace/evaluation/prepare-in-house-advpii-review.py --stage prepare --expected-protection-bindings-json $FrozenBindingsJson @Common
```

The command block includes the twelve raw-input hashes, eleven execution-code hashes, and three add-on helper hashes. Root still has to review and create the Compose overlay and pin-manifest file, then verify the mounted inputs match these pins. Stage 2 must use root's independently frozen `bindings` output. Root must not accept a machine-generated preflight as its own trust anchor: compare its exact bindings, all twelve captured input hashes, all eleven code hashes, and actual image/mount evidence before freezing. The CLI has no command-line path to bypass these checks.

The preflight prints a bounded JSON object with status, `InHouseProtectionBindings` digests, aggregate coverage counts, input raw digests, source-code digests, and professor-pending status. It never returns key members. The stage-2 result prints counts and output hashes only. The private pool output includes source prompt text and a private UID/component map, so keep it inside the fresh named Linux volume, check actual directory/file modes (`0700`/`0600`), and do not copy it to the Windows host. Preparation sets `no_allocation`, `no_model_scoring`, and `not_authorized_for_fitting`; it is only a blind review-package preparation result, not reviewed labels, partition allocation, a fit, or a score.

## Stop conditions and unresolved gates

Stop before stage 1 if the DRAFT acceptance gate is unresolved, source revision or any raw hash differs, the pin manifest is not the exact frozen serialization, the private add-on volume cannot be mounted read-only, the Compose image/mount merge is ambiguous, or the output volume/container already exists. Stop between stages if actual protection bindings or any input/code hash maps differ. Preserve failed containers, volumes, and bounded logs under a new versioned audit record; do not retry into the same volume or output child.

This operator mapping does not establish the current plan's source quotas, broad-label eligibility, availability of 4,000 new reviewed rows, component floors, or any eventual model/runtime evidence. Professor confirmation is pending. No source row is annotated or allocated by these steps. Fitting and test scoring remain outside this assignment and require their own accepted immutable protocol and reviewed implementation gates.
