# Fixture-protection add-on design review

**Decision: CLEAR for bounded implementation only.** This is not approval to access or prepare actual review packages, fit models, or score data. The design is sound if implementation preserves the trust and compatibility checks below. Professor confirmation remains pending; no fixture truth or paper-readiness claim is implied.

## Scope and evidence reviewed

- Design note SHA-256: `8dfe6230c3e6900450d77e3ba496e8e6eca561bacea23362e879e0597d69d1ee`.
- Source checkout: `feat/dev-testing` at `61f12995dbcd3df0b72ebdd4361b62e451670472`.
- Read shared/research instructions, coding standards, relevant repository/evaluation READMEs, and the full prospective `docs/in-house-transformer-study-plan.md`.
- Inspected only the named contracts: `advpii_review.py` (`ReviewBindings`, pool construction and response validation), `advpii_review_io.py` (seven-input snapshot/recheck and historical validator flow), `advpii_structure.py` (`validate_protected_union`), `clean_augmentation_grouping.py` (`opaque_exclusion_key`, `ProtectedKeys`, `build_components`), `training_data.py::training_text_key`, and `evaluate-contextual-regressions.py::load_cases`.
- Read only metadata from `paper/research/contextual-cascade-fixture-review.json`: 48 reviewed cases, 12 families, 24 controls, 17 disclosure candidates, 7 ambiguous exclusions, 4 explicit visibility hints, and `professor_confirmation: pending`. Did not open fixture JSONL, source datasets, key artifacts, locked partitions, model files, or run code.

## Findings

1. **The proposed protection union is correctly separated and ordered.** Keeping the historical artifact and `validate_protected_union` unchanged, then fieldwise-unioning the fixture-derived IDs/exact-text/normalized-text keys before `build_components`, matches the grouping contract: `build_components` gathers usable relationships before applying protected exclusions and removes a whole connected component after closure. Reusing `training_text_key` and `opaque_exclusion_key` prevents a fixture-specific normalization/key scheme. Empty fixture `groups` is appropriate: family IDs, labels, and text are not evidence of AdvPIIBench source lineage or native-identifier aliases.

2. **The provenance chain can prevent forged/self-asserted keys, provided the independent receipt commitment is truly external.** The note requires captured input bytes, exact frozen fixture/rubric/review digests, source/helper pins, recomputed artifact/add-on digests, receipt-to-artifact checks, and a caller-pinned raw receipt SHA. The implementation must obtain that expected SHA from the reviewed host-side plan/receipt channel, never from the add-on receipt being validated. It should recompute keys from the captured fixture `case_id` and exact `text` bytes and compare the derived sets to artifact keys; matching a copied embedded digest alone is insufficient. The listed forged-key, stale-pin, changed-byte, and receipt-mismatch tests cover this boundary when the expected receipt SHA remains fixed.

3. **Compatibility and downstream binding requirements are recognized.** Existing `ReviewBindings` has a single `protected_union_sha256`, and response validation binds source, pool, rubric, and text; therefore the add-on must introduce an explicitly versioned preparation/protection identity and carry it through the manifest, pool, and response envelope without overloading the historical field. The design correctly requires the existing `prepare_review_pool()` default path and identities to remain byte-for-byte unchanged, with tests for the legacy path and no graph read after either protection proof fails. Its snapshot/recheck, exclusive fresh output, sanitized error, and source-pin practices are consistent with the existing I/O boundary.

4. **The proposed pool/label timing is consistent with the draft study.** Freeze quota rules before package creation; determine realized quota/component-floor eligibility only after committed provisional reviews and before fitting; fail without relaxing or replenishing. Family IDs are not promoted into protection aliases. The reviewed labels stay provisional until Professor confirmation, and the 48 synthetic cases do not become training examples or ground truth for source labels.

## Limitations and implementation gate

No source case bytes, actual protected artifacts, package data, or candidate rows were opened; this is a design/provenance review only. Before any package operation, independently review the executable code pins and externally anchored receipt, test original-byte rechecks and exclusive output under the actual path policy, verify combined-identity serialization is distinct from the historical digest, and show the legacy preparation path remains unchanged. Any failure blocks preparation. This review does not authorize data access, allocation, fitting, scoring, or model installation.
