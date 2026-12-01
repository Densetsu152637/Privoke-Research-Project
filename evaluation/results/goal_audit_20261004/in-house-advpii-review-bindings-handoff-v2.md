# Pure bindings truth-invariant correction handoff v2

Stable tip104119564e741a5debb980784c27dc934dee9ffd, parent96b610fbe77c1aa0f66b6f73103dd5cffb0cec84 preserved without amend. Branch codex/in-house-advpii-review-bindings; worktree D:/Git Worktrees/cascade-runtime-docs/Privoke-Research-Project; original baseb9f14c91c1293936b13e6c6f018e574b7bb76211. Clean checkout verified after commit; source writes stopped. Only two assigned source files changed in this correction.

Read independent review-v1 SHA66480687... and reproduced retained-truth mechanism. The new shared _require_pre_review_rows invariant requires every retained ParsedNativeRow.grouping_row.reviewed_has_pii is None. Called by builder, InHouseReviewPool.__post_init__, and public pool validator BEFORE protected-key verification/rebuild. Response-envelope validation invokes that same public pool validator before any legacy response processing. Dataclass replacements containing True or False with a coherent rebuilt graph now fail construction; objects reconstructed without constructor checks also fail both public validators using unchanged external trust/preparation identity. Unknown None semantics and legacy schema/digests/helpers remain unchanged. No extra scientific/IO/model change.

Focused tests add two cases with True and False subtests: actual dataclass-replacement rejection; validation and response-envelope rejection after coherently rebuilding graph while retaining original identities. The second case deliberately bypasses only constructor checks during synthetic reconstruction, then calls unpatched real validators. Assertions confirm graph assignability changed and original preparation identity/trusted bindings remain unchanged. Mocks assert legacy pool rebuild and response processing are not reached, rather than supplying expected outcomes.

Actual host C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_advpii_review.py -v:15 PASS,0 SKIP,0 failures. Separate existing test_advpii_review.py:11 PASS,0 SKIP,0 failures. Strict UTF8/AST both owned files PASS; unstaged/staged diff --check PASS; exact two-file diff48insertions/3deletions inspected. No Docker/Linux/integration/source scan/data/package/model/final/network operation. Independent re-review and root-owned Linux validation remain required. Configured gpt-6.1-sol Specialist/medium, balanced ceiling; actual telemetry unavailable.

| Source | Canonical LF SHA256 |
| --- | --- |
| evaluation/privoke_eval/in_house_advpii_review.py | 9e53b93a3782da024c0941a7a91a6328a35b2697225f91f5f099aba9c6ae751c |
| evaluation/tests/test_in_house_advpii_review.py | dbbd282806d422905bd4b9fb5cf070c6c9f3d6c6b8adb8240cbcf4c2d7711e63 |

Root retains review-v1 and original handoff/commit. This handoff does not supersede future external trust/12captures/source-attestation/private-output requirements and does not authorize actual package preparation, labels, allocation or fitting.
