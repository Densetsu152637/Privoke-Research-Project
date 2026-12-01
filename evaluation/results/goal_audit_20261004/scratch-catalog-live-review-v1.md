# Independent live scratch catalog review V1

Verdict: **BLOCK**, scoped to two substantive filesystem/error boundaries at immutable `83677c068d6bde3f62ca9e475328c974d5f045f5`. Normal sole-writer atomic install/replace/remove logic is otherwise supported by source and the added tests; it does not resolve the boundaries below.

Workspace: `D:/Git Worktrees/external-pii-summary/Privoke-Research-Project`; branch `codex/scratch-catalog-live-install`; base `2243c92dbc6b752bcb46b4bd1ec9f915d3c2dbdd`. Exact HEAD and clean status were verified before and after review. Only the three assigned paths differ from base. Reviewer `/root/presence_critic`, immediate manager `/root`, configured gpt-6.1-sol Specialist/high with balanced/Specialist ceiling. No descendants or source/Git writes. The only write is this ignored receipt.

## Commitments and checks

| Reviewed path | Raw SHA-256 | Canonical LF SHA-256 |
| --- | --- | --- |
| `services/model-streaming-service/cmd/server/catalog.go` | `b2ecf57518226bd3d3a51edd734beef9e06b0d9ccb75f71e41e8eb97ca1f4e5d` | same |
| `services/model-streaming-service/cmd/server/scratch_catalog_live_test.go` | `62c82e9787a0534d0e185436beddf29008cb84a02a50bff2f4ac0f88a0fea73a` | same |
| `docs/README.Model-streaming-service.md` | `d9eccb2cc9a6ac883eddd6a64572d42d1e3d1ca764012343c02c0c962c5bb712` | `3b307e37cf4ff618c0218e4af25f37eb157f4153f4416adac1366b0ff9f971be` |

Read-only references: `artifact.go` LF `f952891a19ca55c24b79c33f32a5e55e534a1cf3ca1166a09edfb4fb9083056b`; `streaming_server.go` LF `5cb96e913665f707086bef81d0286468a08ade0051577b4c28300331dd74b161`; `scratch_presence.go` LF `83e3af371d8ccfe47ebb4b6972eb63d6bc6447f6790836bdc8b41b2ec22262a7`.

The full three-path diff and complete changed Go sources/tests were read, alongside the existing request/stream/health/artifact loader and relevant legacy tests. Applicable AGENTS/research/coding/git instructions, documentation index, streaming/artifact/shared-contract guides and evaluator Go-test invocation were read. `git diff --check 2243..83677c0` passed. Local `go` command discovery found no executable: **no reviewer Go compilation, unit execution or race run** was performed or substituted. Seven new top-level tests cover all six IDs, install, replacement/removal, health, static bad file kinds/identity, unknown/traversal IDs and concurrent install/remove. They are source-reviewed tests, not locally passing results.

Root reported Linux race V1 setup failure caused by an executable/tmp issue and a V2 run in progress. No successful root race result is asserted in this receipt. Root owns Docker/generated bindings/integrated checks.

## P2: stat failures are manufactured into optional absence

`catalog.go:125–130`, `scratchFileExists`, returns `err == nil` for every `os.Lstat` outcome. `validate` at lines 196–199 skips any false result; `contains` at line 142 gives the same false answer to RPC error classification. Thus a permission or I/O error is treated as a missing optional file. Health can return `SERVING`, and `GetModelParameters` can return `NOT_FOUND`, even when the known file cannot be inspected. This contradicts the declared distinction between optional absence and an invalid/unavailable present artifact.

Precise source-backed counterexample: a known canonical scratch path yields a non-`IsNotExist` `Lstat` error; the production predicate returns false; `validate` continues instead of failing. This is a deterministic control-flow finding, not an executed filesystem-error or Go test. The existing static malformed/symlink/directory tests all produce successful `Lstat` and therefore do not cover it.

Smallest correction: distinguish absent only with `os.IsNotExist`. Propagate all other inspection errors to health as `NOT_SERVING` and RPC as `UNAVAILABLE`; do not lose that classification by calling the same Boolean existence predicate again. Add an actual consumer regression for a bounded injected stat failure (or a real inaccessible path where the test identity permits it), covering health and request status. Keep true removal as `NOT_FOUND` and truly absent optional files nonblocking.

## P2: before/after pathname checks are not bound to the file actually read

`catalog.go:104–119` takes before/after `Lstat` snapshots around `loadModelArtifact`. The unchanged `artifact.go:95–117` independently takes another `Lstat`, then opens the pathname and reads without checking the opened file's identity or regular-file status against any snapshot. Outer `os.SameFile(before, after)` therefore establishes only that the pathname points to the same inode at the two outer observations. It does not establish that bytes were read from that inode.

Precise source-backed ABA interleaving: original canonical regular file A is observed by both initial stats; its name is replaced by a symlink to a valid outside-catalog artifact B with the same requested ID before `os.Open`; B is read and passes strict checksum/schema/model validation; A is restored before the outer final stat. The current guards can accept B while the before/after path identities both describe A. A simpler static replacement of the resolved catalog-directory path with a directory symlink is also not identity-bound: the new child `Lstat` observes a regular target, since it does not reject symlinks in ancestors. Neither interleaving was executed here; unavailable Go execution is not represented as an observed reproduction. Ordinary atomic replacement without restoration is correctly rejected by the outer inode comparison and is a distinct case.

Smallest correction contract: pin the resolved catalog directory identity for scratch operations and bind each bounded read to an opened regular file whose descriptor identity matches the accepted child entry, with the directory/path/file rechecks needed before accepting bytes. A descriptor-relative/no-follow read from the bound directory is one implementation; an equivalent verified opened-file and directory-identity path is acceptable. Parsing must consume the exact bounded bytes from that accepted descriptor, rather than reopening a pathname during validation. Keep the 8 MiB bound, strict checksum/model/config checks and legacy behavior. Add a deterministic actual-consumer hook/test that changes the path between inspection and open, plus a catalog-directory substitution negative. Do not broaden this into general same-process adversarial authentication or unrelated artifact-format redesign.

## Supported scope and remaining gates

- `isScratchModelID` enumerates exactly three profiles times two modes; only those constants become child filenames. Unknown/traversal requests use the existing immutable static map. No request mutates that map or triggers an arbitrary directory rescan.
- Each explicit known scratch request reads the canonical file afresh. Successful loading still goes through the strict shared Go artifact/checksum/model validator and produces response metadata from the exact returned artifact bytes. A single unary response pins the unchanged streaming implementation's chunk sequence. Atomic replacement/removal is visible on later requests; cached startup entries do not resurrect removed scratch files.
- The six scratch IDs cannot become `latest`. Static legacy IDs and latest resolution remain on the existing startup map/path logic. No mutable map write was introduced in request/health/catalog listing. The new tests deliberately tolerate `NOT_FOUND`/`UNAVAILABLE` during concurrent atomic changes.
- With successful inspection, absent optional scratch files leave baseline health intact, and a present malformed/symlink/nonregular/wrong-ID file is rejected. The two findings concern guarantees outside those successful-inspection paths; they are not allegations that the normal install tests fail or that actual catalogue replacement was observed.

No Docker, actual catalogue/artifact data, service calls, private keys, research datasets, models, protected final examples, downloads or network were accessed. No performance, fitting, safety or deployment conclusion follows. Integration, generated-code compilation and Linux race checks remain root prerequisites after corrections. Actual token telemetry is unavailable; only root reports overall elapsed time and session usage. Writes stop after this fresh receipt.
