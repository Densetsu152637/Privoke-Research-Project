# Independent review: contextual fixture-protection add-on v1

Date: 2026-10-04. Reviewed source commit `803794915aa9305c889e2f90b9ad9bd067218bf4` (base `61f12995dbcd3df0b72ebdd4361b62e451670472`) in `D:/Git Worktrees/contextual-fixture-protection/Privoke-Research-Project`, branch `codex/contextual-fixture-protection`. Verdict: **CLEAR for the pure add-on implementation and synthetic tests only**. No fixture rows/prompts, protected keys, source data, locked examples, final set, or model files were opened.

## Review findings

The helper operates on caller-captured bytes and performs no file I/O. It checks byte limits and all three input hashes before parsing; JSON parsing rejects duplicate properties, invalid UTF-8, and non-finite constants. The row parser enforces the pinned closed field allowlist, unique case IDs, strict boolean/nullable target types, shared category/action/sensitivity/visibility vocabularies, and the frozen composition counts. The review record is closed-schema and bound to the case/rubric hashes and pinned review bytes.

Protected keys are derived only from fixture case IDs and text: IDs use the existing `opaque_exclusion_key("id", case_id)`, exact text uses SHA-256 over the original UTF-8 string, and normalized text uses `training_text_key` plus the existing opaque text-key domain. Family IDs are not converted into source group aliases; labels/categories are not serialized as keys; the group set remains empty. Artifact and receipt use canonical JSON, domain-separated content/combined digests, actual deduplicated counts, and exact helper/source bindings. Validation checks the externally supplied raw receipt digest before parsing it, binds the artifact bytes, rebuilds the expected artifact/receipt from captured inputs, and compares exact bytes before returning derived keys. Historical key construction is not altered.

The custom `FixtureProtectionPolicy` supports synthetic tests with alternate byte pins; its API documentation says production callers must use `DEFAULT_POLICY`, and there is no CLI override in this pure module. The future IO adapter must preserve that boundary and independently pin the received receipt SHA. This review does not validate any adapter or actual artifact capture. The committed default pins expect canonical-LF fixture bytes, while an IO caller must capture and verify the raw file and canonical-LF commitments before supplying canonical bytes; this difference is explicitly documented in the prior handoff.

No material defect found in the reviewed scope. Professor confirmation remains pending; this is not approval to prepare real review packages, fit, score, or claim ground truth/paper readiness.

## Validation

- `PYTHONDONTWRITEBYTECODE=1`, `PYTHONPATH=evaluation;shared/python`, `python -B -m unittest evaluation.tests.test_contextual_fixture_protection -v`: **10 passed**.
- Worktree was clean at reviewed tip; `git diff --check` passed.
- Synthetic coverage includes input hash-before-parse, external receipt hash-before-parse, forged keys with copied digest, stale helper bindings, duplicate JSON keys/IDs, unknown fields, invalid visibility, unique-vs-deduplicated key counts, and fieldwise/domain-separated union.
- No Docker, network, real fixture bytes, source rows, protected artifacts, models, or scoring was used.

## Reviewed canonical-LF source SHA-256

- `evaluation/privoke_eval/contextual_fixture_protection.py`: `3baff360760b10de3d989f9cc88f82828c1200681c9cdb3dda22c5ec8abeabee`
- `evaluation/tests/test_contextual_fixture_protection.py`: `645bb1aad2b01b7182403c74aa54984608ab14892dc313ebdd2cc0b7ec50d539`
- `evaluation/privoke_eval/clean_augmentation_grouping.py`: `f6224182c32c1437e7380f33cf382d1f77f36705a6542a3bced4c350626a3e44`
- `shared/python/privoke_model/training_data.py`: `c74d687c134b48825a2821663f322e3d77e18c46f8db51282b810f9cccf5c578`
- `evaluation/evaluate-contextual-regressions.py`: `305d0d9cd8bfa98fa7671f4aace5d5734ec3b36a3ea10d1953853c3290f70d47`
