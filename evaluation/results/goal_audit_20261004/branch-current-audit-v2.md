# Branch-content and ancestry audit (current snapshot)

**Snapshot:** 2026-10-04 03:39 UTC. Read-only review of `feat/dev-testing` at `7ada0ea48a443a7faa8da411c7551ba136694218`; main worktree was clean and reported 18 commits ahead of its cached `origin/feat/dev-testing` tracking ref. No fetch, merge, checkout, or branch mutation was performed. Full ref-level metadata is in the adjacent `branch-current-audit-v2.json`.

## Current ref classification

The snapshot contains 55 local and `origin/*` refs including current HEAD: 15 other refs are ancestors of HEAD, 37 non-ancestor refs have only patch-equivalent commits under `git cherry`, two refs expose unmatched patch commits, and HEAD is the current ref. Patch-equivalence is not ancestry and does not establish that a branch ref itself was merged.

All six cached `origin/*` refs are ancestors of current HEAD. This includes `origin/main` (`cee25523f2983cb48cde8322bdf14b89169bb8ef`) and the older `origin/feat/dev-testing` (`9998e8986c7924223ea4598cb1ba683e32ade0ba`). Local `main` is also an ancestor. These are cached tracking refs; this audit did not refresh them.

The prior `codex/contextual-cascade-runner` exception remains resolved by the earlier exact-path squash evidence: squash `25713af6183f26b0da47e1d31b1d8dad75f6749b` is an ancestor of current HEAD, and prior receipt `branch-audit-squash-resolution-v3.json` records byte-exact hashes for both owned paths. The branch ref is not an ancestor, and `git cherry` still reports its four commits unmatched, so the conclusion is specifically “resolved by reviewed squash evidence,” not “branch merged.”

## Remaining live worktree deltas

- `codex/advpii-blind-preparation` ref `1f592a713caba4ae4d52e9a51af3c6c0be58f169` is already an ancestor of HEAD. Its active worktree has two untracked files not represented by that ref: `evaluation/privoke_eval/advpii_review.py` and `evaluation/tests/test_advpii_review.py`. Those are pending worktree content and have no committed SHA yet.
- `codex/installed-browser-evidence` is at `e9bef180b813842ddd07310dccc19baa6e397640`, based on `af91493b39ec9004ee22fc28c46f187ed4286c22`. It has one unmatched commit affecting seven paths: `evaluation/Dockerfile.browser-installed`, `evaluation/run-installed-browser-capture.mjs`, `evaluation/run-installed-browser-unit-tests.mjs`, `extension/test/installed-browser-evidence.mjs`, `extension/test/installed-browser-evidence.test.mjs`, `extension/test/installed-browser-resources.py`, and `extension/test/installed-browser-resources.test.py`. Its current worktree was clean at the snapshot. This is the only current unmatched committed branch delta not covered by prior resolution evidence; do not merge it until its owner marks it ready and root reviews overlap with intervening HEAD changes.

The earlier branch refresh receipt checked 46 refs at `af91493`; this audit includes the current 55-ref snapshot. The refreshed docs branch `codex/advpii-structural-docs` (`07b2572670bdca4c75a39804d8594982d3656d20`) is non-ancestor but has two patch-equivalent commits; it is not a missing content delta under the current patch check.

## Safe integration conclusion

The historical branch set and fetched/cached remotes are resolved by ancestry, patch-equivalence, or the cited squash proof, subject to the distinction above. The AdvPII preparation worktree has two uncommitted new files, and the browser-evidence branch has one unmatched commit. These are the only remaining candidates requiring owner completion and root review; no integration or conflict resolution was attempted. The index identifies all 55 exact ref names and SHAs plus each ancestry/patch status for repeatable review.

**Scope limit:** no source contents, private datasets, secrets, Docker state, or network state were inspected. This is a ref/worktree metadata audit, not a review of the pending code.
