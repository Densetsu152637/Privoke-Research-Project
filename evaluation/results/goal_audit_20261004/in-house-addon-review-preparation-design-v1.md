# Addon-aware in-house blind preparation: bounded implementation contract v1

Decision: implement a new explicit preparation path in two sequential, nonoverlapping assignments. The legacy pure helper and historical validators remain frozen. The old actual review IO path remains BLOCKED by `advpii-io-followup-review-v1.md`; no addon mode flag makes it safe. This is a source/API plan, not permission to scan, label, allocate or fit.

Authoritative source checkpoint: b9f14c91c1293936b13e6c6f018e574b7bb76211. Configured reviewer: gpt-6.1-sol Specialist/medium, balanced ceiling. Actual token telemetry unavailable. No candidate/key/fixture/model/locked data was opened; discovery used source code, synthetic test code and prior source-review receipts only.

## 1. Ownership and dependency sequence

Worker A owns NEW `evaluation/privoke_eval/in_house_advpii_review.py` and `evaluation/tests/test_in_house_advpii_review.py` only. It supplies the frozen dataclasses, pool identity and response-envelope validator below, with pure synthetic tests. Existing `advpii_review.py`, allocator, grouping and fixture validator are read-only.

After A is reviewed and frozen, worker B owns NEW `evaluation/privoke_eval/in_house_advpii_review_io.py`, `evaluation/prepare-in-house-advpii-review.py`, and `evaluation/tests/test_in_house_advpii_review_io.py` only. Its IO module contains two public, deliberately narrow facilities: source attestation and private output context. No generic framework/extraction is needed. Model these facilities on the reviewed fixture IO algorithms, adapting only their input registries and output filename allowlist; independently test them through the new actual consumer. Do not import the frozen fixture IO private functions or copy its whole builder.

Keep `contextual_fixture_protection_io.py` frozen: its V3 LF source pin c0321127e2b74733b1c5f4c582951fd3140ccc9fdbadf61880d8f61bbbaf12e5 remains valid. Use public `contextual_fixture_protection.validate_fixture_addon`, `combine_protected_keys`, and `combined_protection_digest` directly. Root reviews both implementations and Linux tests before actual package creation. No other worker writes these five paths.

## 2. Pure API and distinct identities

Use frozen records with recursively immutable mappings/tuples and private content repr=False. Digests are lowercase SHA256; revisions lowercase full SHA1; strict integer schema version, no bool substitutions, closed fields, no optional addon/default fallback. Canonical identity bytes are UTF8 JSON sorted keys, compact separators, ensure_ascii=False, allow_nan=False.

`InHouseProtectionBindings` exact serialized fields:
- schema_version=1, kind='privoke-in-house-protection-bindings-v1';
- historical_artifact_raw_sha256, historical_receipt_raw_sha256, historical_union_content_sha256;
- addon_artifact_raw_sha256, addon_receipt_raw_sha256, addon_content_sha256;
- combined_protection_sha256, internal_protected_keys_sha256;
- fixture_input_raw_sha256: exactly fixture/rubric/review;
- fixture_input_consumed_sha256: exactly fixture/rubric/review (fixture/rubric canonical LF, review RAW);
- addon_producer_revision, addon_helper_raw_sha256: exactly grouping/normalizer/fixture_validator;
- professor_confirmation='pending', review_status='reviewed'.

`InHouseReviewBindings` exact fields: schema_version=1, kind='privoke-in-house-review-bindings-v1', legacy (exact serialized ReviewBindings), protection (above), study_plan_lf_sha256, preparation_design_sha256, allocator_design_sha256, preparation_pin_manifest_raw_sha256, execution_code_raw_sha256 (closed reviewed role registry). Each commitment comes from the operator's externally trusted freeze, not a manifest's own claimed trust.

`InHouseReviewPool`: core: ReviewPool (private); bindings: InHouseReviewBindings; preparation_identity: str; review_pool_sha256: str. No mutable override of core fields. Core.pool_sha256 retains the legacy package-content commitment. New review_pool_sha256 = SHA256(canonical {schema:'privoke-in-house-review-pool-v1', bindings:<all bindings>, legacy_pool_sha256, graph_membership_sha256, private_members_sha256, pool_size, selection_streams}). preparation_identity = SHA256(canonical {schema:'privoke-in-house-review-preparation-v1', review_pool_sha256, bindings:<all bindings>}). It is deterministic; run_id/time/output pathname are not scientific identity.

Functions:
1. `build_in_house_review_pool(parsed_rows, full_graph, bindings, combined_keys, validated_native_spans_by_uid) -> InHouseReviewPool`.
2. `validate_in_house_review_pool(pool, *, trusted_bindings) -> None`: exact external bindings equality, recompute both versioned identities and core commitments; validate actual combined key digest before build/reclosure. It must not accept caller-edited bindings and recomputed self-hashes as proof.
3. `validate_in_house_review_responses(pool, envelope, *, trusted_bindings, expected_preparation_identity) -> Mapping[str, ValidatedReview]`.

The response envelope is closed `{schema_version:1,kind:'privoke-in-house-blind-review-responses-v1',preparation_identity,review_pool_sha256,responses:[<unchanged legacy response objects>]}`. Verify its identities and trusted pool before delegating to legacy validate_review_responses. Individual decisions remain explicit present/absent/uncertain; unsupported or unknown never becomes false. No detector labels or partition roles enter the envelope. Only a later separately approved caller may allocate validated responses.

Important legacy semantic boundary: current ReviewBindings.protected_union_sha256 is the validated historical artifact's **union content digest**, not its RAW file SHA. Preserve that meaning in the inner binding. New historical_artifact_raw_sha256 binds exact bytes separately. Set the inner protected_keys_sha256 to `advpii_review.protected_keys_digest(actual_combined_keys)`; that is a consistency binding, not a historical receipt assertion. The new versioned bindings explicitly say it is combined. Do not rewrite historical proof metadata, fake a combined historical union artifact, or claim the old receipt attests addon keys.

## 3. Twelve captures and external authority

`InHouseReviewIOPaths` frozen fields: parquet, source_audit, protocol, rubric, protected_union, protection_receipt, pin_manifest, fixture, fixture_rubric, fixture_review, addon_artifact, addon_receipt, output. Exactly twelve inputs; output is not a capture.

`InHousePreparationTrust` frozen fields: source_revision; input_raw_sha256 (exact twelve roles); pin_manifest_raw_sha256; historical_receipt_raw_sha256; addon_receipt_raw_sha256; addon_producer_revision; addon_helper_raw_sha256; execution_code_raw_sha256 (closed role map); plan/design/allocator pins. The redundant SHA fields must equal their corresponding role entries. No CLI policy/test override. Source dataset/audit/protocol/rubric constants remain the reviewed frozen constants. All operator trust is supplied independently of parsed receipts. A self-consistent untrusted manifest cannot authorize its own hashes.

Twelve captures are sufficient for this boundary: the independently trusted pure addon receipt plus producer revision/helper pins permits exact addon recomputation from captured fixture inputs. Root separately verifies the addon builder IO manifest/image/ACL receipt as an operational prerequisite. If root requires the new consumer to verify that manifest too, explicitly revise this contract to thirteen inputs and add an addon_io_manifest RAW trusted hash/schema; do not silently fetch it by pathname or pretend it is captured. This plan chooses twelve.

Capture all twelve before ANY JSON decoder, validator, Parquet opener or source row conversion. Use O_NOFOLLOW input FDs, regular-file/stat identity before/after reads, bounded reads, total128MiB/perfile64MiB maximum with tighter existing fixture/addon bounds. Capture into TemporaryDirectory0700 files0600 on container-local FS. Store original path identity and RAW hash; reject symlinks/reparse/unsupported platforms. Seven historical snapshots keep fixed basenames, particularly `protected-union.json`; use role-specific subdirectories so names cannot collide. No original input path is passed to validators.

There is no claim of simultaneous filesystem snapshot across twelve files: individually coherent captures, external exact hashes and original-path rechecks provide the explicit consistency boundary. Original rechecks occur before validation/reader opening, before first batch conversion, after full scan, before output and before terminal publication. Replacement with equal bytes but different inode is also rejected. Caller mutations cannot alter consumed captured bytes.

## 4. Attest consumed code, not caller filenames

Public `attest_preparation_sources(source_root, captures, expected_raw_digests, *, imported_modules, imported_bindings) -> SourceAttestation` and `SourceAttestation.recheck() -> None` live in the new IO module. Production registries are fixed, not CLI-provided; synthetic internal hooks may replace dependencies only in tests.

Bootstrap code hashes are supplied in the external trust object (CLI fixed repeated `--code-pin role=sha256` arguments), not obtained by decoding the captured pin manifest first. After attestation, decoded pin-manifest role hashes must exactly equal that external map. This avoids a source-attestation bootstrap cycle or a hidden thirteenth file. Before any input decoder/Parquet: capture trusted code bytes; check RAW externally pinned digests, loaded module __file__/spec.origin against exact trusted source paths, loader.get_code against compile(captured UTF8 source, exact filename), and recursively compiled code-object inventory. Verify source-defined functions/classes/methods/properties/static/classmethods from AST against live objects; verify nested code objects within their enclosing actual functions. Dataclass generated methods are excluded from AST claims but actual class identity/provenance is checked.

Explicitly join aliases at each execution edge to their defining modules (new IO parser/structure/core wrapper imports, pure wrapper legacy builder and fixture functions, structure protection/normalizer helpers, parser grouping types, review/grouping training_text_key). Foreign same-name helpers, changed class methods or altered nested code fail. Include IO module's own source-defined functions in attestation; CLI main and fixed path setup receive the same source binding before delegation. Do not rely on comments or only a hash of a supplied root tree.

Registry includes new IO/pure wrapper/CLI plus native, structure, grouping, legacy review, protection core/IO, fixture core, normalizer; use a new closed pin-manifest schema `privoke-in-house-review-code-pins-v1` with source_revision and each fixed role's relative path/RAW+LF hash. Historical receipt helper hashes must still exactly equal historical producer pins; addon helper hashes must equal its separately frozen producer pins and current consumed code where required. If source line endings differ across execution checkouts, regenerate/review the actual RAW pin manifest externally; LF hashes are descriptive, not substitutions for RAW execution hashes.

## 5. Actual consumer order and checks

Public `prepare_in_house_review_pool(paths, *, trust, source_root, results_root) -> InHousePreparationResult` raises only a sanitized boundary error (fixed stage/error_code); CLI returns fixed exit1 with no traceback/input values. A success result carries identities/output file hashes/counts, never keys/UIDs/text. No production monkeypatch or policy override.

Sequence: strict trust/path/platform validation; hold approved results FD; attest loaded code; capture12; recheck originals/code; validate captured audit/protocol/rubric; validate captured historical union/receipt unchanged; independently recompute keys from its artifact and require equality with returned keys and receipt RAW/artifact/content bindings; validate captured addon with DEFAULT_POLICY and externally trusted receipt/revision/helper pins; union all four key domains; recompute BOTH combined_protection_digest and internal protected_keys_digest; verify bindings; recheck; verify captured Parquet checksum/size BEFORE opening; validate file Arrow schema/count and EVERY batch schema BEFORE to_pylist; full scan104728 with strict cross-batch duplicate UID rejection; all reviewed truth remains None; preserve excluded bridge rows; close full graph against actual combined keys; build pure versioned pool; recheck code/inputs; serialize privately; publish manifest LAST.

Use `validate_fixture_addon(canonical_lf(fixture), canonical_lf(fixture_rubric), RAW fixture_review, RAW addon_artifact, RAW addon_receipt, expected_receipt_sha256=external, expected_source_revision=external producer, expected_helper_source_hashes=external pins)` exactly. LF normalization is CRLF-to-LF only, never Unicode normalization/strip; retain original RAW identities as well as consumed identities. Historical protocol/rubric use only existing specified LF guards; everything else stays RAW. Unknown/malformed annotations remain structurally excluded, never clean truth. Literal spans use exact Unicode offsets and value_fuzzy-or-value; base typed values alone are identifier links. Eligible span adapter is small reviewed code in the new IO module, not an import of old IO private functions.

No quotas/seeds/floors change: legacy pool cap12096, ordinary6200/hard1232/positive4664 and positive4/component; allocator quotas/floors are deferred and untouched. Packages reveal exact prompt/rubric/native span locations, opaque review_id and no category/group/partition/model-score fields. New opaque preparation identity may be supplied to reviewers without revealing protected keys. Reviewed fixture status/professor pending is recorded; it does not by itself block package preparation.

## 6. Descriptor-bound private success and failure publication

Public `PrivatePreparationOutput.open(results_root, output, *, allowed_files) -> context manager`; methods `create()`, `verify_identity()`, `write_exclusive(filename, bytes)->sha256`, `write_failure(stage, code)`. Closed allowlist: review-packages.jsonl, private-review-map.jsonl, manifest.json, failure.json. No caller-chosen filenames/path fragments.

Require POSIX dir_fd/O_NOFOLLOW/O_DIRECTORY support, fail closed on Windows before input capture unless a separately reviewed ACL implementation is assigned. Hold results/output FDs and checked ancestor/inode identities across every success/failure write. Fresh direct results child only; mkdir relative to held results FD0700 then open/fchmod/fstat it; files relative to held output FD O_EXCL|O_NOFOLLOW0600, write fully/fsync/mode/stat/recheck. Hold contexts until terminal result including failure paths. No unsafe unlink/rmdir/cleanup via original or replacement output path. Private snapshot cleanup is confined to its retained task-owned TemporaryDirectory, not output ancestry.

On output identity loss: abort and close descriptors; do NOT write failure.json through replaced path. If directory remained verified, best-effort sanitized failure.json uses same FD writer, preserving earlier partial private files. Failure manifest is never a success marker. Complete manifest uses exclusive terminal write after data hashes and final rechecks, fsync file/directory and recheck; return success only after that. Mode evidence is POSIX-private publication, not proof against a privileged attacker or undetectable move/restore between checks.

Manifest closed kind='privoke-in-house-blind-review-preparation-v1', schema_version1, statuscomplete, scope review_preparation_only, identities/bindings, input_raw_sha25612, input_consumed_sha25612, code/pin manifest hashes, graph/private member/legacy/new pool digests, package/map filehashes and filenames, source-row/pool counts, reviewed/professor_pending status, no_allocation/no_model_scoring/not_authorized_for_fitting true, private modes and platform. No keys, raw member IDs, prompt/entity values, exception text or absolute private input paths. Private map retains UID/component/native-stratum relationships under0600 solely for later reviewed-label assembly.

## 7. Meaningful acceptance tests and gates

A: legacy default call/digests/serialized records byte-identical golden synthetic fixture; combined-domain and internal-domain digests differ and change for any of4 sets; addon absent/extra fields/RAW vs content substitutions fail; same core packages but changed valid protection binding change versioned pool/preparation identity; forged bindings/recomputed self-hashes fail external equality; tampered core text/native spans/private membership/pool size fail; response envelope old/missing/wrong identity/partial/duplicate/unknown responses reject; uncertain stays None, valid native category/span evidence unchanged.

B: invoke actual new CLI/consumer with synthetic bounded reader. Wrong external trust/code/foreign helper/import shadow/nested function/class method must fail BEFORE decoder/opener; any one of12 mutations during capture/validator/open/batch/write fails before next protected stage; historical/addon proof failure produces no graph; original same-byte replacement fails identity; reader receives immutable snapshot/fixed basename; wrong file/batch schema forbids conversion; crossbatch UID duplicate fails; excluded bridge protects otherwise eligible member; addon collision exercised separately in all4 domains (addon groups normally empty; synthetic combined keys exercise groups).

POSIX tests: wrong modes/existing output/inputlinks, output/parent rename and symlink replacement after mkdir/before first file/after first file, error-handler replacement, partial writes/fsync/error/descriptor-close paths. Assert no writes in replacement/outside directories, no private content in exception/stdout/failure, owned partial evidence preserved and handles closed. No source-grep order assertions: mutation hooks act through actual stages. Linux mandatory tests must run without platform skips; Windows refusal plus portable pure/source-attestation cases can run on host. Real PyArrow schema/batch conversion tests remain mandatory in root Docker. No fitting/data gates are satisfied by synthetics.

Commands after stable review: `python -B -m unittest discover -s evaluation/tests -p 'test_in_house_advpii_review*.py' -v` with existing evaluation/shared PYTHONPATH, strict UTF8/AST and diff check; root alone runs Docker. Then independent focused review of versioned trust joins, full graph and output race tests. Only then root freezes actual producer pins/12 trusted RAW hashes and invokes package creation once in fresh private output. No pool replenishment, allocation or model execution is authorized here.

## 8. Remaining concrete prerequisites

Actual addon artifact/pure receipt and reviewed operator provenance are not yet supplied; correct producer image/pins and frozen external trust must precede actual consumer invocation. Pin-manifest authority must be outside the manifest (operator-owned expected RAW SHA and reviewed source revision). No real combined digest is invented. The twelve-input contract intentionally does not attest an addon IO manifest internally; root must choose the explicit separate provenance gate above or approve a thirteen-input amendment before implementation.

Current historical proof/content semantics are preserved despite ambiguous old field name. Existing legacy actual IO still requires separate remediation if ever executed; the new entry point does not repair it. Source registry pin/hash creation, private Linux execution, actual Arrow conversion, reviewer response collection and subsequent allocation remain unrun. No additional wire/runtime/model change is necessary.

## Source inventory at the checkpoint

RAW hashes below are actual Windows checkout bytes; canonical LF hashes remove CRLF only. These are discovery commitments, not future execution pins.

- `evaluation/privoke_eval/advpii_review.py` RAW `2ad7754fd422dbb1a6eb28dbf75397bc610444394a7401ed80068afbfa551574`; LF `e77d263d1b520996a27a272a88376ba1c618d17aead824b88de7b1e22cdbc726`.
- `evaluation/privoke_eval/advpii_review_io.py` RAW `1a5c4e41043fbeea9adc38ad1f0fbd385ef7e9be777cc1b53e5e059f5aa6b333`; LF `60ba11d62bbbb142a9b713b9297b48353d85a1e76e7f205cf6ea5d55c0c2ff8d`.
- `evaluation/privoke_eval/advpii_structure.py` RAW `2e3b69a22705084cf683ac892428601336967ffb93a0891877ac15c4f4f56083`; LF `a0488561541581497a9f22cb4bb1406894bb9b04c86fb41c22a71a4fd0786908`.
- `evaluation/privoke_eval/advpii_native.py` RAW `8c3747a6bfc11befbd1e47d47c21b03c10cfbd3f98e94da36709b97af6478380`; LF `e2f320a0bcdf1fecf818407a9e4d658ee762c6a3e3e1571d35553273e54a17e5`.
- `evaluation/privoke_eval/clean_augmentation_grouping.py` RAW `418da6aeea199a0ead94b39a623f278697d5a3b5cfe104c0e8c058438aaf4fa6`; LF `f6224182c32c1437e7380f33cf382d1f77f36705a6542a3bced4c350626a3e44`.
- `evaluation/privoke_eval/clean_augmentation_protection.py` RAW `7664ae91a5525de054547ee6921c4cfdfbaf2ac1440ef401767cfd48f8fbeb99`; LF `184ce9e8bf0394e70afada1aacebd562711146205c599ea6b79dbcf5749c2303`.
- `evaluation/privoke_eval/clean_augmentation_protection_io.py` RAW `6e08ec636dfe99712154c33ae527330ec4e4e5af0cd62cb7eede57e158ea31f8`; LF `1fb8027c13fc3728d69b8f515e2ba6198299f5c4581e63fdd2a7ce62e219df12`.
- `evaluation/privoke_eval/contextual_fixture_protection.py` RAW `6b4917a2b0ab3d3ad7c2a823e72a995a730ca73c4242c58d7d30a5e6cbd75d9c`; LF `3baff360760b10de3d989f9cc88f82828c1200681c9cdb3dda22c5ec8abeabee`.
- `evaluation/privoke_eval/contextual_fixture_protection_io.py` RAW `9833be6a075977ad8e71e8d5d19a9bd4a7aaf6f8ac6dca2cc97bb08f0675dcdf`; LF `c0321127e2b74733b1c5f4c582951fd3140ccc9fdbadf61880d8f61bbbaf12e5`.
- `shared/python/privoke_model/training_data.py` RAW `1bdeeff73310808a3468eb54f6d94a16a008b02e027ba3f9d749602636024f0b`; LF `c74d687c134b48825a2821663f322e3d77e18c46f8db51282b810f9cccf5c578`.
- `evaluation/prepare-advpii-review.py` RAW `7039d26442ad336626f57dd6399485ea438a88fc570c10861b3a171db0b18585`; LF `523c81dcab3e9e37b863d56a8b3327be6ce3106564d16264fbb3a408f42790a3`.
- `evaluation/tests/test_advpii_review.py` RAW `d1c3cfd34b00c3ba3df37690c8986f6a60bebb7f2978ba2a95f471cc4d32de03`; LF `cf50f36e6acdf536893fc45893bb0daeaf0d274836f3bcc952c1c7a05e7d74cf`.
- `evaluation/tests/test_advpii_review_io.py` RAW `d9dff81733073a224d86710592359932e71a45de024a4ccc76bfc6597ef99ec8`; LF `ea4527f0e7189bb60b548d0d20982cba8385d3c123024e61757e0a3209a2d8d3`.
- `evaluation/tests/test_contextual_fixture_protection_io.py` RAW `318a7052acfcebd15439a820211580d76f0bedc3a554993d21ab3b34489a227e`; LF `dafa8db53b709ed747d603e7518e5b9772c0488b5f828949cdeee7f5aff741c3`.
- `docs/in-house-transformer-study-plan.md` RAW `edbe78532793b79fa0e8bfa195af0bc90f5f660da09fcaa61bf81154a28f7f4f`; LF `2dcaa5f98e3f8075bc11c7a2025b7e6e853a860819b9123f8fd319851b3dacbd`.
