# Independent preparation IO re-review v2

Verdict: **BLOCK** at frozen `0042962586d396aeeae4d8bac355873f7120a330`, branch `codex/in-house-advpii-preparation-io`, worktree `D:/Git Worktrees/contextual-fixture-protection/Privoke-Research-Project`. Base `e99acdf6`; prior reviewed tip `f689a8202f6af44a22f3750ba7be7a17407bb4d9`. Exact tip and clean checkout verified before/after. Source author remained stopped. This reviewer writes only this new ignored receipt; V1 remains immutable.

Role: independent critic, immediate manager /root; retained configured gpt-6.1-sol Specialist/high, balanced/Specialist ceiling. Actual token telemetry unavailable. Partial timing: 2026-10-04 10:01:38 UTC through 10:05:37 UTC validation checkpoint, excluding receipt publication. No Docker, network, actual research data/Parquet/fixture content, private keys/volumes, models, final examples, RPC, serving, source or Git mutations occurred. All runtime probe mutations were restored in-process.

## Frozen source and evidence

The complete two changed-file diff and new CLI were reviewed, with full source/test context and unchanged portions retained from V1. Shared/research/coding/git instructions, documentation/evaluation context, current in-house training status and prospective study plan were read. Native parser, grouping, structural graph, legacy pool and versioned blind bindings remain read-only references. The prospective plan's draft status and all data/protocol gates remain intact.

| File | Actual RAW = canonical LF SHA256 |
| --- | --- |
| evaluation/privoke_eval/in_house_advpii_review_io.py | 79b1eb9a6e941294eb1fc7c8933f0e74c4420464e4be4dd4b2518be7bc5b753b |
| evaluation/prepare-in-house-advpii-review.py | 560804be70d07266e903095ece6dca0bcf8db0820377045587df6de5d5b94d05 |
| evaluation/tests/test_in_house_advpii_review_io.py | c1dee895583c7e0e379c01af43c6ed9b9144e5e5756615a83460179e18bfdefc |

Root-located handoff v2 actual RAW `2b01c459028e3ec0d9ac70eab7fd105cc8420f3f874a94e02150a1b131d6f11a`; worker-location handoff v2 is absent. Prior immutable V1 receipt was read. Root's executed V1 output-name counterexample was read as script, stdout and terminal: `probe-in-house-output-file-substitution-v1.py` commitment `43d247bec198a747d0fa89d0872595523a205a67f54ffcdcc09ef12821afb1b5`; stdout `0e8b3bf36d07dfaea578c3915b844b54c3e0bb2b3d3bbdf5edb2a28ae81f0318`. Terminal CID `1155807c040b98535641d7abb52bba07e0d0bfebb11e22c8e22facd384cbcc22`, image2bf, exit0: substitution occurred, old hash was returned, named bytes differed. This upgrades the V1 source finding to independently read actual Linux evidence without modifying V1.

## Remaining blocking correction

**P1: trusted code objects can still execute with foreign globals.** `_attest_module` lines655–734 checks code/defaults/annotations and `_attest_module_globals` lines537–611 checks the defining module's globals. Neither checks that each audited source-defined live function actually uses that module dictionary as `__globals__`. `_verify_parser_edge` lines939–959 likewise omits function global namespace identity. A FunctionType clone can therefore retain the exact pinned code/defaults/module/qualname/annotations while executing against different semantic constants.

Independent probe used the genuine full `_attest_code` and `_verify_parser_edge`, with no guard/decoder/parser code mocked. Genuine control full attestation passed. A synthetic negative row with attack operation `synthetic_unapproved` parsed eligible=False. Then:

1. Copy `native.parse_native_row.__globals__`, adding only that operation to the copy's `_PII_OPERATIONS`.
2. Construct `types.FunctionType(original.__code__, altered_globals, original.__name__, original.__defaults__, original.__closure__)`; copy original module/qualname/annotations/kwdefaults.
3. Temporarily join this same clone into native, IO and structure `parse_native_row` aliases so alias equality remains coherent.
4. Actual full `_attest_code` **accepted**, actual `_parser_contract_snapshot` plus `_verify_parser_edge` **accepted**, and actual parser returned eligible=True for the previously rejected synthetic row.

Host source-read flags alone were adapted (`O_NOFOLLOW=0`, `O_RDONLY|O_BINARY`) for known regular public source files, matching the V1 portable probe boundary. No source bytes changed, no actual inputs were touched, and all clones were restored. This is executed semantic evidence, not Linux descriptor acceptance.

Smallest correction: bind audited source-defined unwrapped functions/methods to `vars(their verified defining live module)` and retain that identity at parser edges. Keep defaults/annotations/semantic replay and imported-alias checks already added. Cover same-code foreign-global clones in actual guard rejection tests. Dataclass-generated functions and stdlib decorator wrappers need narrowly verified provenance rules appropriate to how Python constructs them; do not blindly apply the module rule to a trusted stdlib wrapper or broaden exceptions to arbitrary callables. Python/stdlib remain trusted; no claim defeats unrestricted replacement of guard code itself or undetectable move/restore between checks.

## Status of the five V1 defects

1. Parser constructor aliases, module constants, function defaults and dataclass method layout now receive meaningful replay/explicit semantic checks; prior straightforward foreign constructor and allowlist/default mutations reject in focused tests. The foreign function-global clone above leaves executed semantics unresolved.
2. Live execution checks now recur at decode/validator/Arrow/graph/pool/publication boundaries; per-row parser guard follows batch conversion. This closes the prior file-only design in principle but inherits the missing global namespace check. The test named schema-callback mutation mutates at the second injected guard, which actually runs before the schema call; correct its naming/setup to demonstrate the claimed real schema callback boundary.
3. Named-file verification now checks relative no-follow inode, regular type, owner,0600,nlink1,size and actual content; output verification checks the closed entry inventory and all prior file commitments. This directly addresses the confirmed V1 substitution. The root V2 failure is a test expecting a later error: unlinking the open original makes its nlink0, so `file_mode_unavailable` is a valid earlier safe rejection. Preserve this fail-closed behavior. For an identity-specific test, rename the original and create a distinct regular0600 replacement (as the root V1 probe did), then assert rejection/no success marker. Private directory FDs and confinement remain intact; no unsafe cleanup was added. Actual POSIX acceptance remains pending a passing corrected root run.
4. Manifest now contains exactly twelve consumed-input hashes and actual legacy pool, graph membership and private member commitments at lines1430–1445. CRLF conversion applies only to protocol/rubric/fixture/fixture-rubric; remaining roles stay RAW. These values come from captures/core rather than invented metadata. Structure is corrected; a successful genuine synthetic consumer still needs to verify their values, rather than regex syntax alone.
5. Capture fixture hashes now match the twelve synthetic files; exclusive create errors are sanitized. Required Linux validation is still failed and the positive control remains compromised by test setup described next.

## Test isolation and actual consumer gap

Both parser mutation tests (test file lines339–379) assign `io.parse_native_row` directly and never restore it. Independent isolated execution reproduced each test passing while `io.parse_native_row is original` and `io.parse_native_row is native.parse_native_row` were both False afterward. Reviewer restored each alias in finally. Alphabetical Linux suite then reaches public preparation with a foreign parser still installed. Restore all mutations through patch/finally and assert restoration. Separately, the positive test changes `review.SOURCE_SHA256` to a synthetic value at line235 while unmocked `_check_semantic_contracts` retains the frozen production commitment. An isolated probe of that exact override rejects `attest_code:semantic_contract_mismatch`. Use a narrow internal synthetic fixture seam appropriate to the frozen-data contract; do not weaken/expose a production trust override to make the test green.

The positive test retains genuine parser/group/full graph/pool consumers in its intended setup, improving V1 coverage, but currently cannot establish successful integration. It still mocks source attestation, historical/addon validation, Arrow reader/schema and frozen source commitments. Require a corrected successful synthetic control with those seams honestly recorded and real affected consumers/manifest commitments, plus root's real PyArrow/POSIX checks. Full 104728-row source scanning remains unauthorized and unrun here.

## Actual checks

Host `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_advpii_review_io.py -v`, explicit evaluation/shared-python PYTHONPATH and PYTHONDONTWRITEBYTECODE=1: **24 total,16PASS,8POSIXskip,0fail**. Strict UTF8/AST of three assigned files PASS; `git diff --check f689a820 0042962586d396aeeae4d8bac355873f7120a330` PASS. Clean stable tip PASS before/after. Independent actual source guard clone probe and test-isolation probes described above completed; no persistent module mutations survive.

Root actual Linux V2 terminal independently read: `in-house-preparation-io-tests-terminal-v2.json` RAW `3adb2e79c62f006b705efc5684ecb8545fddbdc593dc18ab961bb77934cd75c8`; stderr RAW `efd5d15e3d004a2aaea4ceaec8877dd363b24bd10a41be6ee28f2a93b0cb73f3`. CID `8950060f3a8ab641fc80e0df896c924c878c7190aad6b0b0f1550896ec14c2bc`, exact image `sha256:2bf32e1dd5ba86d33f69654191953eb4487118cb0ee62a0226beaa43fdbffd47`, readonly source/networknone, exit1: **24 total,22PASS,1FAIL,1ERROR,0skip**. FAIL is earlier sanitized rejection in file-substitution test; ERROR is `prepare_source:preparation_failed` in positive public preparation. Neither is represented as acceptance.

Assign only the bounded global-namespace and test-control corrections, freeze a new source revision and rerun affected host/Linux checks and independent guard probes. Actual preparation and all downstream review/allocation/fitting/scoring gates remain separate. Stop writes after receipt hash/ignore and stable-tip verification.
