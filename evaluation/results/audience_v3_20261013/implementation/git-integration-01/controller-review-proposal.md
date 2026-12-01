# AU3-GIT-CONTROLLER-INTEGRATION-01

Status: integrated seven-file delta passes focused checks; ready for root review and separate primary commit. No worktree commit/push or primary index mutation performed.

The seven NEW controller/server/comparison/test files were copied byte-exact from the accepted training-02 handoff SHA256 `952b7c5efc0cedfa4bc3d3c8e7b0361a66eba6fdfccd4f26989a1b2d2e20bfc4`. They are tested atop the exact prerequisite tree `a0c09c87616524406d21c036fdad3fc89ff172dd`, now committed in primary as `8e414f07b37e12f66984f0737c6d75c9fce72e57`.

Both existing host environments pass the complete 20-test training/comparison set: Torch 2.11 CPU study environment in 10.094 seconds and Torch 2.12 encoder environment in 8.703 seconds. The commands assert that controller, comparer, serving wrapper, inherited EN3/PH3 modules and both tests import from the isolated worktree. Toy fits and mocked RPCs exercise mechanics; CURRENT assets are only hashed. The previous 122 unchanged checks were not repeated.

Exactly 27 fixture files are enumerated across the three CURRENT selected packages and three linguistic ORIGINAL packages: each manifest, safetensors, config and vocabulary, plus each CURRENT evidence file. Twenty-one files required copying; six existing config/vocabulary copies matched. Full manifest/asset SHA256 pins were verified before copying, after copying and again after tests, for both primary and worktree. No directory-wide model copy or real-model forward occurred. [Expanded fixture and source manifest](controller-materialization-01.json), SHA256 `85c4c5ae90b8949777dd7f2b573e899969cb61cd2988781a67ee10cf00a17178`.

- [Exact seven-file delta](controller-proposed.patch), SHA256 `21cd2e1ccd3ca1e27e82e02d1ce3490a29d9513e074b0fefa1d17874f2165e05`.
- Combined proposed Git tree: `e9241f920bbebf9e3328b3abf2137804d5509d28`.
- [Exact tree/source/test evidence](controller-proposed-review.json), SHA256 `51a427b643544eefc71cf0e6e50699015a932febc8200b100fdfbf188521c960`.
- [Both host execution records](controller-tests-01/result.json) retain exact commands, module-path assertions, outputs, exits and durations.

All seven sources compile. The isolated index contains the unchanged 51-path prerequisite proposal plus exactly seven controller additions; its delta from the committed prerequisite tree is exactly those seven paths. Indexed and tested working text agree after line-ending normalization. Staged diff check passes, primary index is empty, and no unstaged tracked or nonignored untracked files remain in the worktree. Root retains publication and eventual worktree cleanup ownership.

This is integrated mechanics evidence only. Actual automatic/v3 network pilots, real AU3 fitting/export/native parity and FRESH comparison remain pending.
