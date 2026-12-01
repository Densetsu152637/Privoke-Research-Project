# PH3-V2-HISTORY-REVIEW — seven pinned snapshots

2026-10-13. Ready for root review. Historical training claims **pass** the bounded independent check; one evidence-hash transcription correction is needed. This review does not revisit historical evaluation scores, open protected-final payloads, run inference or mutate source/Git.

Reviewed ledger: `epoch-history-v2-inventory-01.md`, SHA256 `d22eb0353640864dddf381137bffaa2f948c63f2f57668e0f949cd2b9a48b365`. Independently opened the completed registry `evaluation/results/v123_comparison_20261013/protocol/protocol-02.json`, SHA256 `bb10e93b155ae1bf22cc03a16bd318a7da612b691b0fb4fb2b8042d423e3f0d2`, all seven pinned artifact JSONs and six named fit-response JSONs. All seven actual artifact byte hashes match registry and ledger pins. The V1 balanced ancestry file also matches `dcacb490bf19cf771fe4084e7f3484d83daee040609c496c1aef04f0da779b51`.

| Snapshots | Independently established applied history |
| --- | --- |
| `v2-original` | revision0; metadata inherited training_epochs360; explicit preparation without training/promotion; zero readout initialization |
| `v2-window-42`, `v2-window-43` | revision0; accepted response selects BASE/no_update; applied_version equals base_version; all29 parameter groups exactly equal original BASE |
| `v2-legacy-42/43/44` | revision1; accepted applied train.1; actual summary counts directions_attempted64/directions_completed64 and65 parameter states; summary final fingerprint equals pinned artifact fingerprint; training_scope full_encoder |
| `v2-window-44` | revision1; accepted selected/applied train.1; actual trace contains64 steps, selected_step64; summary selected/published/terminal fingerprint equals pinned artifact fingerprint; training_scope full_encoder |

All four updated artifacts differ from BASE in all29 parameter groups, including six head groups, encoder embeddings/layers and three readout query groups. This independently supports joint encoder/head/readout scope rather than merely trusting a configuration label. The actual completed/applied counts are distinct from metadata/configured limits. Metadata training_epochs360 remains inherited bootstrap history in all seven; no independently established V2 contextual epoch total follows from those fields. Report the completed64 steps/directions and leave actual contextual epochs unknown. BASE-selected configurations do not count as applied updates.

**V2-HASH-01:** the ledger's `v2-window-43` fit-response hash is mistyped. Actual SHA256 of `evaluation/results/task_query_window_20261012/host-v2/cells/v2-window-43/fit-response.json` is `8131e07f1537b850f40b7c592bea6992e19c5b926f245e8f705bed5d134bdde5`; the ledger prints `8131e07f1537b850f40b7c592b4e6992e19c5b926f245e8f705bed5d134bdde5`. Correct that locator in an authorized revision/addendum and bind its new hash. This does not change the verified fit outcome/history. Other five fit-response hashes match their ledger entries exactly.

No remaining substantive history discrepancy found within this seven-pin assignment. This review verifies local applied-step/provenance fields and parameter equality; it does not establish upstream training epochs or infer them from configuration. Exact PH3 fresh results remain separately accepted in `fresh-comparison-review.md`.
