# AU3-GIT-INTEGRATION-01 — corrected commit-tree proposal

Status: ready for root review and commit authorization; no commit or push performed. This supersedes the original proposal's acceptance claim. Its patch and evidence remain immutable history.

Root identified that the original proposal shipped three methods which had been excluded from the test command because they exercised unshipped CLI/query features. Scoped passing tests did not establish a coherent commit tree. The worktree-only repair removes the exact unsupported shared contextual and dual-runtime methods and replaces the taxonomy offline-CLI method with a standalone test preserving its runtime invalid historical TRAIN rejection assertion. The primary versions of all three files remain byte-identical, with independent hashes retained in [test-projection-repair.json](test-projection-repair.json). No production implementation changed.

The three affected suites now run in full with **no command exclusions**: shared contextual 12/12, dual-runtime 5/5, taxonomy 11/11. [tests-affected-02/result.json](tests-affected-02/result.json) retains exact host commands, exits, durations and stdout/stderr hashes. Combined with unchanged accepted checks, the final proposal has **122 passing methods across 18 suites**, plus the worktree source-path/release-load assertion. The taxonomy replacement assertion is counted as its standalone test, not counted twice. The earlier three exclusions describe historical testing only; none is required to run the three shipped suites now.

- Worktree: `D:/Git Worktrees/audience-v3-integration/Privoke-Research-Project`; branch `feat/au3-integration`; base `62781a840a81f75f390d92682b6e7f8644342142`.
- Corrected proposed tree: `a0c09c87616524406d21c036fdad3fc89ff172dd`.
- [Full corrected patch](proposed-tree-02.patch), SHA256 `880548648edb905c96058ae33a1ca47e8bb9533de7c8538f7a6976435ad2fd58`.
- [Corrected inventory and evidence](proposed-tree-review-02.json), SHA256 `02a3369c73d188faf795af6a23dd86fd6dc53efae82b6f3fa05994fe1257ab9d`.
- [Three-method projection delta](test-projection-repair.patch) and [corrected staged stat](proposed-tree-02.stat).

The staged proposal remains confined to 51 authorized paths. All 41 candidate Python files compile; staged diff check passes. Tested working bytes and indexed bytes are equal after line-ending normalization only. Primary index is empty. No unstaged tracked changes or nonignored untracked files remain in the worktree. Existing source, fixture, maintained generated-client and host-environment evidence is retained in the first proposal's linked records; unchanged tests were not rerun.

This validates isolated proposed-tree mechanics and stubbed contracts. Live automatic/v3 network pilot, model fitting and FRESH comparison remain pending. Root retains publication and worktree cleanup ownership.
