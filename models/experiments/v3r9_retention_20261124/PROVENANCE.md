# V3-R9 retention reference releases (24 Nov 2026)

Built by `privoke-training` `tests/retention_v3_release.rs` (same code path as the `privoke-v3-retention-reference build`
generator) in Docker `rust:1.99.1-bookworm`, release profile, from the pinned standard releases
`models/standard-releases/privoke-v3-<tier>` (the routine root, not `initials/`) and the approved bank
`evaluation/results/iterative_fuzzer_20261011/train-sensitive-retention/approved-train-bank.json` (sha256 c9b0b641...a41a).
Per tier: `<tier>/references.json`, `<tier>/manifest.json`. Pins (sha256 of manifest.json) are `RELEASE_PINS` in
`rust/crates/privoke-training/src/retention_v3.rs`. Local, Git-ignored; contains no prompt text (ids and numbers only).
