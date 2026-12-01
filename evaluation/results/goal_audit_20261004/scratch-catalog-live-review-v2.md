# Independent live scratch catalog review V2

Verdict: **BLOCK for build compatibility** at frozen `cdcefcaddf5761d37b91859302dc78c025d94333`. Both V1 filesystem/error findings are addressed in the corrective source and have meaningful deterministic consumer regressions, but the current revision does not compile with the declared Go 1.25 toolchain. No tests or race checks ran in root V4.

Workspace `D:/Git Worktrees/external-pii-summary/Privoke-Research-Project`; branch `codex/scratch-catalog-live-install`; base `2243c92dbc6b752bcb46b4bd1ec9f915d3c2dbdd`. Review parent was `83677c068d6bde3f62ca9e475328c974d5f045f5`; root-formatted revision is atop author correction `3f8d397`. Exact tip/clean status verified before and after review. The root formatting delta was verified with `git diff --ignore-all-space --exit-code 3f8d397..cdcefcaddf5761d37b91859302dc78c025d94333`: no substantive change. Only four assigned files change from V1.

Reviewer `/root/presence_critic`, immediate manager `/root`; configured gpt-6.1-sol Specialist/high, balanced/Specialist ceiling. No descendants, source/Git edits, Docker, live catalogue/service/RPC, actual models/data/protected-final examples, private keys, downloads or network. The sole write is this fresh ignored receipt; prior V1 RAW SHA `c6954948574679afa0a61c9b055086a4804b34ac0bb0686beb8af8b642a2d2c0` remains unchanged. Actual token telemetry unavailable; root owns overall timing and usage.

## Source pins and reads

| Source relative to reviewed workspace | RAW SHA-256 | Canonical LF SHA-256 |
| --- | --- | --- |
| `services/model-streaming-service/cmd/server/catalog.go` | `15272ae8609cf158567439111220e4a7a623b6aabef52ab5e449f0256f0f1c2e` | same |
| `services/model-streaming-service/cmd/server/artifact.go` | `1d3b31ef26352a5b0324b185110eb7b6281dc1279711b71adced40ae9104f965` | same |
| `services/model-streaming-service/cmd/server/scratch_catalog_live_test.go` | `0dc4fa8fa94e36638ff7aaec03b1c99daac0c2d6f1ea054ec092d44047581ff3` | same |
| `docs/README.Model-streaming-service.md` | `9dd807f572c4b6b9391d88c1b052590218bbb81838adb83c9396d592c6909de8` | `34848cbb73f9d70d78605a842b1e905d0429b131726d47668c74744c49037e34` |

Read the complete corrective four-path delta, full corrected catalog, extracted artifact byte parser, all added boundary tests, Go module/toolchain declaration, and unchanged request/stream/health/strict scratch and legacy references retained from V1. Applicable AGENTS/research/coding/git, streaming/artifacts/shared/evaluation documentation context is unchanged. `git diff --check 83677c0..cdcefcaddf5761d37b91859302dc78c025d94333` passed. Local Go discovery still found no executable: no reviewer compile/unit/race run, simulated pass, installation or alternative runtime was used.

## Sole remaining blocker: unsupported os.Root method

At `catalog.go:60`, `directoryRoot.ReadDir(".")` calls a method absent from the declared Go 1.25 API. This is an actual compile failure, not a speculative availability concern. `go.mod` requires `go 1.25.0`, and the service development image uses `golang:1.25.12-bookworm`.

Smallest compatible correction: open `"."` with the already pinned `directoryRoot.Open`, use the returned directory file's `ReadDir(-1)`, and close/check that handle on success and failure. Preserve the existing pinned root, failure-close path, canonical directory identity and unchanged startup inventory behavior; do not revert to an unbound pathname rescan. Freeze a new revision and rerun mandatory root Go/race/gofmt checks. No broader architecture or format change is needed.

## V1 findings addressed in source

### Missing versus inspection error

`scratchEntryInfo` wraps `errScratchArtifactAbsent` only for actual `os.IsNotExist` results from the known child lookup. Other inspection errors propagate. `validate` skips only that sentinel and rejects other inspection failures; `contains` reports non-absence failures as a known but unavailable model, preserving existing RPC `UNAVAILABLE` classification instead of manufacturing `NOT_FOUND`. Missing optional files remain nonblocking, and removal retains `NOT_FOUND`.

`TestScratchCatalogPropagatesStatErrors` uses a per-catalog stat seam, nil in production, and invokes the actual public request and health consumers. It requires `UNAVAILABLE` and `NOT_SERVING` for the injected error. This precisely covers the source-backed V1 error-control-flow counterexample. It has not yet executed at this revision because compilation failed.

### Descriptor-bound bytes and directory identity

The catalog opens an `os.Root`, captures its directory identity, retains it on success and closes it on startup failure. Live scratch operations verify both that handle's directory identity and the configured canonical directory pathname identity. Exact six-ID child names remain the only dynamic filenames.

`loadScratch` requires a regular inspected entry, opens it relative to the pinned root, requires an opened regular descriptor with the same identity, reads at most `maxArtifactBytes+1`, rejects empty/oversize bytes, rechecks the child and directory identities, and calls `loadModelArtifactBytes` with that exact captured byte slice. It no longer invokes the pathname-opening loader after inspection. The extracted parser preserves all prior duplicate/schema/config/tensor/checksum/model checks and adds its own nonempty/8 MiB byte bound. The static legacy pathname loader delegates to the same parser after its unchanged read.

Deterministic new actual-consumer seams/tests cover an inspected-file ABA swap with original path restored, an outside-catalog symlink during open, and directory-path replacement. Descriptor mismatch/root containment/directory identity now reject the source-backed V1 cases. Tests restore the original file and require its original version afterwards. The tests are meaningful regression source, but no executed rejection is claimed until root can compile and run them.

The unchanged immutable static map, six explicit IDs, latest rejection, per-request scratch reload, absence semantics and optional invalid-file health behavior remain intact. Test seams are per-catalog fields, nil in production; the concurrent atomic-install test does not mutate them. No request inserts or removes map entries. The directory root is a catalog-lifetime resource; the new test factory registers cleanup. No general hostile same-process authentication claim is introduced.

## Root-operated build evidence

Read root `scratch-catalog-live-tests-v4.stderr.log` and joined its digest to `scratch-catalog-live-tests-terminal-v4.json`:

- Proof RAW SHA-256: `f31764877eec550f2f6925c85d35f63d48a7a32c82b0a5960b21de91b96dc2bd`.
- Stderr RAW SHA-256: `f2930866cf1c7153c2c01e91ceeec842f39de337d294b68af5eb5b79ec3aeef1`.
- Source: exact `cdcefcaddf5761d37b91859302dc78c025d94333`.
- CID: `60495c7fd3b1b734fe2375e785d461256017e7c0d81027d68c6510129beadbe7`.
- Image: `sha256:2d0ebf523033be1feb70e7ec2c885817fa7e967c061cb6d96e7340060ab5b5f2`.
- Terminal exit 1, OOM false, not running.
- Decisive compiler diagnostic: `cmd/server/catalog.go:60:32: directoryRoot.ReadDir undefined (type *os.Root has no field or method ReadDir)`.

This is root-owned Linux build evidence, not reviewer Docker execution. **Zero V4 tests/race outcomes are asserted.** Prior passing normal-install checks cannot waive this build failure. Real catalog install/removal, source/image authorization and integrated generated-wire/race validation remain root prerequisites after the narrow repair. Writes stop after receipt hash verification.
