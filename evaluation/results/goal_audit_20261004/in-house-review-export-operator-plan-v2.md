# Bounded review export operator plan v2

ROOT alone operates these drafts. No Docker, private input, prompt, map, model or label was accessed to prepare them. Source preparation revision remains `2c663e5b1e485be022914291b24260ef9cbe6ae6`; the preparation's eleven source pins are preserved. Export's thirteen import pins are separately recorded in `in-house-review-export-code-pins-v2.json`.

## Stage gates

1. Review the immutable scripts/Compose/wrapper and resolve selected-service Compose configuration without creating host paths. Inspect actual retained bootstrap container image, mounts, root UID, no added capabilities, drop ALL, no-new-privileges, no network, read-only rootfs, four CPUs, 4GiB memory, 128 PIDs, and six tmpfs mounts. Bootstrap consumes only the SHA-pinned private manifest. Authenticate stdout status and exact closed metadata fields against the previously authenticated preparation. Freeze returned `legacy_pool_sha256`; do not infer it from any candidate or manufacture a pool.
2. Create exclusive host `in-house-review-export-trust-v1.json`, canonical UTF-8 JSON with LF, outer exact `{schema_version:1,kind:"privoke-in-house-review-export-trust-v1",trust:{...}}`. Freeze its actual RAW SHA256 independently. The trust object has exactly ten fields listed below. Review ROOT's actual actor/container join receipt before any actor projection, launch, read grant or prompt exposure; ROOT-private export does not require actual actors to have been spawned. The assignment candidate contains logical IDs `root/review_a_00000` through `root/review_b_00080`, distinct producer IDs and two stable ensembles; it is not authorization and does not assert those actors already exist. Actual canonical `/root/...` task IDs belong in ROOT's separate join receipt, never substituted into the export schema.
3. Require absence of fresh metadata volume `privoke-in-house-review-export-inputs-20261004-v1` and initializer job. Initialize only the three exact readonly metadata inputs after RAW pin checks, using root-owned POSIX destination0700 and exclusive files0600. Authenticating all three inputs precedes any destination creation. Verify retained job exit, stdout pins/count, actual image/mount/security identity and output permissions. Windows metadata source permissions may differ; source files must still be regular, root-owned as exposed inside container, single-linked and nofollow. Preserve any failed/partial volume; never reuse or silently delete it.
4. Require absence of output volume `privoke-in-house-review-chunks-20261004-v1` and exporter job; require authenticated existing metadata volume and the frozen162 logical assignments. Actual ROOT actor joins are a later projection/launch/read-grant gate, before any exposure or judgments. Exporter receives only prepared volumeRO, metadata volumeRO, four source bindsRO and output volumeRW. It creates `/private-chunks/chunks`0700, 162 chunk directories0700 and three files0600 each. The new output mount root is checked empty/root-owned and chmod0700 before the CLI executes. Retain jobs/volumes. Root must authenticate actual terminal/config evidence and inspect aggregate output contract before granting any actor access. No chunk directory, prompt, private map, label or checkpoint bytes are exported to the host.

## Exact trust commitments

| Field | Value/source |
|---|---|
| manifest_sha256 | e0ad3a61d93ba04d4b6022b44591d5d48954add40aecfa2f3c484667e5f5f8b1 |
| packages_sha256 | 6163743218a99bcdbb367b1eff9e42185f6b11260b450072935ace09ed906b7b |
| rubric_raw_sha256 | 10889c78f1823dd6989a50c6e9683887341bdcbb579ecf59b516d6d3cb025388 |
| bindings_sha256 | 452266793992ee2b4cd11b82b3ef9b092be56c40e18094f186eb8e5fc9e64105 |
| preparation_identity | 8afcba0daee826d5abece124bf123537ee5373ba59d5d697652394cee69711f2 |
| review_pool_sha256 | e83533de5b8a7a6d893b40fc6c34f06e607b193706c3eb5d5ee03533eee50b48 |
| legacy_pool_sha256 | Authenticated manifest-only bootstrap output; currently unknown |
| assignments_sha256 | 06e1f596db453e1070d9a63b89569ca2dc0d3eb177af76e42059de9ec5d6c5ef |
| source_revision | 2c663e5b1e485be022914291b24260ef9cbe6ae6 |
| pool_size | Integer12096 |

Bootstrap emits exactly status, manifest_sha256, packages_sha256, bindings_sha256, preparation_identity, review_pool_sha256, legacy_pool_sha256, source_revision, pool_size and row_bodies_read:false. Initializer emits status, file_count3, sha256 object with the three exact metadata names, private_directory_mode0700 and private_file_mode0600. Existing exporter emits only status, chunk_count162, assignments_sha256, manifest_sha256 and export_receipts_sha256. The receipt digest does not by itself establish actor assignment or scientific label quality.

## Draft review and validation

Python AST2 and PowerShell AST passed. Actual `_assignments` parser accepted all162 candidate assignments and rejected five independent controls: repeated actor, repeated producer, wrong index, leading slash and additional authorization field. Strict JSON rejected duplicate keys, NaN and invalid UTF-8. Four malformed manifest shapes rejected. A bounded fake-filesystem initializer control rejected wrong RAW before any destination write. No actual POSIX initializer, Compose config, Docker security, prepared-manifest bootstrap or export was run by this worker. ROOT must review those actual checks before running the next stage.

Wrapper v2 contains no actor-join parameter or guard for ROOT-private export. ROOT must separately validate substantive actual identities and assignments before any actor projection, launch, read grant or exposure. No actor authorization is asserted by these candidate metadata files. Wrapper stages never automatically progress or clean up. CLI strict private metadata reads remain unchanged. Scientific scope remains provisional blind review preparation/export; this provides no fitting, scoring or model-quality clearance.


## V2 correction and retained identities

Use initializer and wrapper v2. Compose v1, bootstrap source v1, assignments candidate v1 and code pins v2 are unchanged. Bootstrap retains its exact v1 job name; initialization and export jobs use v2 names. Existing target volume names remain v1, guarded absent before first write; no volume reuse after failure. The wrapper never progresses automatically.

Initializer v2 holds all original input/output descriptors through success. After final directory fsync it verifies target original inode/path, UID0/mode0700 and exact3 member closure before and after verification; reopens each file with nofollow, joins to original held inode/signature, checks regular/UID0/nlink1/size/output0600, bounded streams RAW content hash, and rechecks every original file signature after the loop. The input readonly originals receive the same final held/content verification. Outputs cannot report metadata_initialized merely from hashes of previously captured source buffers.

Synthetic fake-filesystem positive and five negatives passed: wrong input RAW before any write, same-inode output content tamper during later write with unchanged simulated metadata (caught by readback), output mode change, output named-inode replacement, and original input content change during later write. Actual POSIX/Linux testing remains ROOT's next verification; no real private file was read here.
