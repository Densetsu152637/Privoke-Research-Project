# Independent AdvPIIBench structural scanner review

**CLEAR, scoped to the count-only scanner at `f5dd92521026f9b676d692377cc5533317d0019f`.** Read full `advpii_structure.py`, `scan-advpii-structure.py` and `test_advpii_structure.py` in the stable `dataset-expansion` checkout, plus the approved parser/grouping/protocol/rubric/design contracts. Compared the exact receipt producer at protection-I/O revision `12755a093da4aa98622cac881842973adc287e54`. No material defect identified for the supervised local-input execution described by root. No actual Parquet/protection artifact, source rows or private examples were opened.

## Decisive contract checks

- CLI `scan` validates frozen source audit, protocol/rubric, shared normalizer and root-committed protected union before reading Parquet. `verify_parquet_bytes` checks exact size/full digest. `open_verified_parquet` repeats that check before importing/opening PyArrow. Exact Arrow schema and metadata row count are validated before `iter_batches`/`to_pylist`. `parse_unique_batches` tracks UIDs across batches and fails on duplicates; total scanned count is checked before aggregation. The supplied execution source SHA remains a caller assertion: root must bind it to the actual checkout/image.
- `aggregate_scan` materializes the complete parsed source and builds closure on every row before calculating protected ceilings. Excluded/malformed/few-shot bridges retain valid relationships through the parser/helper. Available native-category rows are counted from structurally eligible members of non-protected components, independently of `assignable_uids`, which remain empty because parser truth is None. Component IDs/UIDs remain local. Reports contain category counts, reason counts, component-size histogram and ceilings only, not raw text, native values, spans, key lists or memberships. Above-quota ceilings explicitly do not establish feasibility, reviewed truth, template independence or the 200-per-class group floor.
- Quotas are exactly ordinary-negative 3,100, hard-negative 900, positive 4,000 (8,000 total), matching train/validation/test allocation. No earlier 3,200 ordinary-negative value remains. Native categories are never promoted to whole-prompt labels or treated as contextual/private-action truth.
- `validate_protected_union` requires the producer's exact twelve receipt fields, completed status, artifact filename/raw SHA, canonical union digest, fixed commitments and source coverage. Its `input_source_hashes` mapping matches current protection I/O, including protocol/rubric canonical LF and raw shared-normalizer hash. Four helper hash fields are validated; the normalizer is pinned, and the receipt's other hashes are bound by the **root-supplied trusted receipt SHA**, not invented from synthetic key-set cardinality. Fixed union coverage is not proven by accepting a handcrafted fixture: trust depends on the reviewed producer and root's independently committed actual receipt.
- Fresh output is exclusive; existing/symlink output is refused. Failed attempts write class/stage/error-code only, never exception text or source values. A report can exist before final manifest publication, so consumers must require a successful run manifest and matching report hash; a standalone partial report is not a completed scan. Arbitrary output-parent confinement/container selection is intentionally root's supervised invocation responsibility, not a generalized sandbox guarantee of this CLI.

## Tests and independent exercise

Host command in the stable checkout:

`C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_advpii_structure.py -q`

**12 tests PASS, zero skips** (the brief's expected 14 differs from this stable file's actual discovered count). These test full-hash-before-PyArrow-import, cross-batch duplicate UIDs, frozen input mismatches, receipt/coverage tampering, safe failed output and immutable existing outputs. They do not open real Arrow data or prove actual physical schema/reader behavior. Host PyArrow schema validation remains unrun; no package installed.

Independent synthetic construction linked a positive row through a few-shot-excluded value bridge to a protected different-text negative parent sibling. Complete-component exclusion removed all three from ceilings, while one unrelated negative remained counted. All four broad reviewed labels remained None and graph assignability stayed zero, while the native-negative ceiling was one. Aggregate JSON contained neither the synthetic identifier nor membership fields. The actual host shared-normalizer raw source hash matched the frozen `1bdeeff73310808a3468eb54f6d94a16a008b02e027ba3f9d749602636024f0b`.

## Canonical LF commitments

| File | SHA-256 (CRLF to LF only) |
| --- | --- |
| `evaluation/privoke_eval/advpii_structure.py` | `a0488561541581497a9f22cb4bb1406894bb9b04c86fb41c22a71a4fd0786908` |
| `evaluation/scan-advpii-structure.py` | `8b58e594d9602ac497dc85003028ab34fb2832d4664c039045c75f25dcf91f82` |
| `evaluation/tests/test_advpii_structure.py` | `0220045a20ba4411e2cca8258c7061eb1ba744b175468813fc782d9473dd2fe8` |

## Remaining real-caller duties

Root must independently bind the approved source revision/image, immutable downloaded-file commitment, actual protected-union receipt SHA and supervised fresh ignored output. Central Docker tests and actual Arrow schema/reader behavior remain to verify. The structural scan may reject quota feasibility; it cannot authorize label review/fitting or establish broad-label/group quotas. No candidate rows, actual downloaded file, private raw protection artifacts, network, Docker/native, models, fitting or final data were accessed. Only this ignored receipt was written. Child token telemetry unavailable; writes stopped.
