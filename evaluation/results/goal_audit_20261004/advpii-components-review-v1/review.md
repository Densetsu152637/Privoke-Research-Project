# Independent review: pure native parser and protected union

**CLEAR, scoped to both pure components.** No material correctness issue found at native revision `d3f6e5a82cc554c8f81bbca5058ccfd32d41ff59` (worktree `dataset-expansion`, base `3a33a7d`) and protection revision `c9764bd3677e219ff62afca54ec69d52a1cbcd86` (worktree `contextual-cascade-results`, base `922505f`). This is not clearance for row access, actual eligibility, an I/O caller or model fitting. Both stable revisions were checked during host validation.

Read full modules and tests, grouping helper, protocol/rubric/labeling contract, approved pinned card/converter/validator source and metadata audit. Brief aliases `docs/Evaluation-README.md` and `validate_piibench.py` resolve in this repository to `docs/README.Evaluation.md` and archived `validate_release.py`; no alternate source was substituted.

## Native parser evidence

`parse_native_row` rejects missing/non-int32/bool UID and `parse_native_rows` rejects duplicate UIDs. Other structural failures add fixed reasons while retaining independently valid parent, raw text and sibling-span value links. Known types, exact Python-codepoint bounds and literal `value_fuzzy or value` correspondence are checked before creating NativeIdentifier links. No casing/Unicode/offset repair occurs. Recoverable base value is required; fuzzy literal alone never becomes a base-value relation. Native categories always leave reviewed broad truth None. Malformed negatives with valid spans and excluded few-shot rows still supply those valid links; operation-name lists cannot become identifiers. Repr suppresses the grouping row; examined errors do not echo source content.

`validate_arrow_schema` inspects exact top-level/nested order, standard list/struct types, int32/string types and nullable flags, allowing only the `item`/`element` list-child naming difference. Source metadata itself established field names/count, not types: actual Arrow-schema verification remains the future caller's prerequisite.

## Protection evidence

`_validate_index` checks fixed source pin/loader hash/seed/algorithm/full-scan aggregates, reproduced-twice assertion, all 1,000 records/929 parent groups, sorted unique key sets, record/direct-exact hashes and prior combined-set commitment. Record IDs must be included in opaque IDs; committed aliases beyond row IDs are deliberately preserved. `_row_keys` retains cross-prefix Nemotron sentence/parent aliases, exact UTF-8 SHA and existing normalized opaque framing separately. `build_full_protected_key_union` requires exact reference/bootstrap/expansion cardinalities, original parsed training prefix, fixed source coverage and canonical text keys; adds both source-heldout partitions; rejects cross-partition ID/group/exact/normalized overlap. It never turns label values into protection decisions.

The commitment argument is explicitly **caller verified**. The helper checks declared pinned values and parsed structure but does not prove those inputs came from the declared raw files. Variable external-partition digest fields are tied to the separately verified frozen preparation manifest by the future caller, not cryptographically recovered by this pure helper. This boundary is documented and appropriate; passing a synthetic fixture with declared commitments is not an I/O validation result.

## Checks actually run

Host Python 3.13, `-B`, synthetic structures only:

- Native suite: 15 tests reported, **13 passed, 2 skipped** because PyArrow is unavailable on the host. Those skipped tests are the actual Arrow schema acceptance/rejection checks. No package installed.
- Protection suite: **16 passed** using synthetic fixed-cardinality references and opaque index; no actual protected index or row files loaded.
- Independent constructions passed: a structurally invalid native-negative row with one good fuzzy/base span retained its protected signed-int32 UID/value bridge to another row; all reviewed labels remained None. Independently computed SHA framing confirmed cross-prefix uppercase Nemotron sentence IDs/groups protect the lowercase parent, while direct raw-text SHA remains distinct from the normalized opaque key.

Commands: `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_advpii_native.py -q` in the native checkout, and the corresponding `test_clean_augmentation_protection.py` command in the protection checkout. Root central Docker verification is still required, including the skipped Arrow cases and integrated import/schema behavior.

## Canonical LF source commitments

Hashes normalize CRLF to LF only:

| File | SHA-256 |
| --- | --- |
| `advpii_native.py` | `e2f320a0bcdf1fecf818407a9e4d658ee762c6a3e3e1571d35553273e54a17e5` |
| `test_advpii_native.py` | `b55e6508efce90c8782ad2440ecdeb86ae42d133d65973e67d75de68705b6130` |
| `clean_augmentation_protection.py` | `184ce9e8bf0394e70afada1aacebd562711146205c599ea6b79dbcf5749c2303` |
| `test_clean_augmentation_protection.py` | `9d5e012b170a2a27106beb762bdce9f709c31bbeab4e7a27dbb188ec3d2f8dbb` |

## Later caller duties

Verify raw immutable files/manifest/partition/index/bootstrap commitments before parsing, verify Arrow physical schema, pass the full source including excluded bridges before overlap filtering, and use None truth for structural scans. Do not treat grouping assignable/positive/negative counts as native quota ceilings when every reviewed label is unknown. Public output must be aggregate-only; UID/component/opaque-key lists and source strings stay private. Review the broad rubric separately from native categories. Actual span distributions, protected overlaps, grouping sizes/quotas and label eligibility remain unmeasured. No candidate rows, downloads, Docker, models, final examples or tracked writes were accessed/performed. Child token telemetry unavailable.
