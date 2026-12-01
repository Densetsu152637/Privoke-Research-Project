# Independent clean-protection IO review v1

Verdict: CLEAR for the scoped local adapter and synthetic validation. No material blocker found. This does not claim a completed real protected-union build, candidate eligibility, label validity, or training feasibility.

Reviewed immutable revision: `12755a093da4aa98622cac881842973adc287e54`, branch `codex/clean-augmentation-protection`, worktree `D:/Git Worktrees/contextual-cascade-results/Privoke-Research-Project`. Source was clean and stable before/after review. Configured reviewer: gpt-6.1-sol Specialist/high, balanced ceiling; no delegation; usage telemetry unavailable.

## Canonical LF source commitments

| Source | SHA-256 |
| --- | --- |
| evaluation/privoke_eval/clean_augmentation_protection_io.py | 1fb8027c13fc3728d69b8f515e2ba6198299f5c4581e63fdd2a7ce62e219df12 |
| evaluation/build-clean-protected-union.py | d976eb79ee2c52f8463cfa73833835b985e4cd4906f0599db18bc8aa9ab56abd |
| evaluation/tests/test_clean_augmentation_protection_io.py | a80cf8d46e6960da300dcdab3488acef7db2c5fdf76422f734304def45b11652 |

Canonicalization replaces CRLF with LF; no other transformation. All three sources parsed successfully and final hashes matched the initial check.

## Decisive checks

- IO lines 111-141 and 313-341: fixed child-file allowlists, symlink/containment checks, and frozen byte checks precede manifest/index/JSONL/AST parsing. Reference construction uses only train.jsonl and validation.jsonl. No development/final input construction, loader invocation, download, or model access occurs. Expanded training must preserve the exact 1,257,228-byte reference prefix; the approved pure builder separately requires the 3,832 parsed original rows as the exact prefix.
- IO lines 144-192: historical preparation binding is fixed to source `85c7f475fb8ebd1529254e4135b774d98505ddb1` and protocol `962198b384aaed7fd5fb98e10c778b295ac6403c0dd1ba5ea376c28ec786eafe`. The current execution revision is separate. Current clean protocol and rubric are independently pinned by canonical LF digest; raw bootstrap and normalizer bytes remain separate commitments.
- Metadata-only real check: `external_pii_20261004_prepared_v3/manifest.json` raw SHA-256 `2b8a63b168d72510ce4e61e03748bf5f7858bdc33b41d15f0095780164658e1c` matched before JSON parse; the adapter's complete frozen manifest metadata contract passed. Approved counts are train 19,993, validation 968, Nemotron heldout 1,000, Meddies heldout 999. Source declarations, partition filenames/hashes, prepared reference commitments, bootstrap/normalizer commitments, historical revision/protocol and exclusion-index commitment matched. No real index, partition rows or group/key lists were opened.
- Actual authored bootstrap source in root and worker matched raw SHA-256 `75422c421d1a80d0cc3321979fb049f1045f02f334586d6fe62d8832f8a5a7dd`. AST-only extraction returned 43 strings without executing the file. Root and worker normalizer bytes matched `1bdeeff73310808a3468eb54f6d94a16a008b02e027ba3f9d749602636024f0b`. Root current clean protocol LF digest matched `3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf`; rubric LF digest matched `203f37b4c77789a0f9c0838905954b9e1b76acf4f7906ab7717849e94616fcd7`.
- IO lines 370-430: approved pure-builder argument names and commitment fields match its interface; opaque saved selection is supplied directly rather than reloaded. Artifact has exactly six top-level fields: schema_version, kind, union_sha256, coverage_counts, verified_commitments, keys. Its sorted opaque keys and union digest align with the pure builder's digest payload. The receipt intentionally uses input_source_hashes and separate helper_source_hashes; it does not expose keys. The scanner consumer's pending shape correction is a separate workstream.
- IO lines 267-272 and 432-472: fresh exclusive output, flushed/fsynced files, content-free failure type receipt, safe exception wrapping, and count/hash-only CLI success/failure output. Partial output is retained as failure evidence. The CLI cannot supply underscored synthetic overrides.

## Executed validation

`C:/Python313/python.exe -B -` loaded only these public helper/test modules, ran `test_clean_augmentation_protection_io.py`: 8 tests passed, 0 failures, 0 errors, 0 skips. Cases cover exact artifact/receipt shape, digest rejection before malformed partition parsing, exact prefix corruption, extra development partition rejection, historical/current protocol separation, existing output/symlink refusal, AST-only extraction despite an executable top-level sentinel, and current protocol content drift. Those IO tests use synthetic byte contracts and a mock union builder; they do not establish actual full-union coverage. Previously approved pure tests were not repeated.

## Real-caller boundary

Root must perform the authorized actual frozen-index/partition build with the real approved pure builder and verify its generated artifact/receipt plus integrated scanner compatibility. This review examined actual manifest metadata only; it did not independently recompute real row/key closure or create a real union. Execution revision is syntactically validated by this adapter, so root's frozen-source/checkpoint procedure supplies the actual Git/source binding. No candidate rows, private partitions, locked selections/examples, model files, Docker, network, fitting or RPC were accessed. Only this ignored review receipt was written.
