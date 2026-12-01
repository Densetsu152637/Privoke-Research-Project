# Independent preparation IO review v3

Verdict: **BLOCK** at frozen `d02e381996d9e74513286c6964201ca74f89dbdc`, branch `codex/in-house-advpii-preparation-io`, worktree `D:/Git Worktrees/contextual-fixture-protection/Privoke-Research-Project`. Author stopped; exact tip and clean checkout verified before/after. Review compares corrective diff from `0042962586d396aeeae4d8bac355873f7120a330`, with prior source/contracts retained. Sole write is this new ignored root receipt; previous receipts remain immutable.

Reviewer: independent critic, immediate manager /root, configured gpt-6.1-sol Specialist/high retained under balanced/Specialist ceiling. Actual token telemetry unavailable. Partial timing: 2026-10-04 10:30:12 UTC through 10:32:08 UTC validation checkpoint, excluding receipt publication. No source/Git mutation, Docker, network, actual research data/Parquet/fixture content, private keys/volumes, package preparation, final examples, model, RPC or catalog/serving operation occurred. Probes use only public source and synthetic rows; every temporary runtime mutation was restored.

## Frozen commitments and reads

Shared/research/coding/git instructions, documentation index/evaluation READMEs, accepted fixed-plan and parser/group/protection/pool contracts were retained and relevant corrections re-read. Complete source/test diff, unchanged CLI, source-defined and generated method attestation, parser snapshot/guard, synthetic preparation, named-file publication and manifest checks were examined. Root handoff-v3 was read in full and RAW verified `56ebfad2028457264ee3aebd0638498751188f2c836416f74616216b334a7d25`; the worker handoff path is absent. Prior immutable review-v2 RAW verified `e36b4341522446886104e5a3299b6dd0f4e351e80fce63eef6d43c14e05db7dc`.

| File | Actual RAW = CRLF-to-LF SHA256 |
| --- | --- |
| evaluation/privoke_eval/in_house_advpii_review_io.py | 43694a7b6a3f73014add0bf0d987a0f8b3368a9169045347bb5c3d65627b9ed7 |
| evaluation/prepare-in-house-advpii-review.py | 560804be70d07266e903095ece6dca0bcf8db0820377045587df6de5d5b94d05 |
| evaluation/tests/test_in_house_advpii_review_io.py | 8284d6afbfd2196df08041686b2d2702ae122e050e833647050e7dead119f9a4 |

## Remaining material constructor provenance defect

**P1: generated dataclass constructor closures are accepted without semantic provenance.** `_attest_module_globals` around lines575–600 compares generated `__init__`, repr/equality/hash code/defaults/kwdefaults against the fresh trusted dataclass, but does not compare their execution globals or closure bindings. The new source-defined-function module-globals check around line704 correctly applies to AST-defined functions; synthesized `GroupingRow.__init__` is outside that inventory. Parser snapshots around lines930–963 retain class identities but no constructor method/closure commitments. Altering a method on the same class therefore survives both guards.

Independent executed counterexample retained all genuine guard/parser code and source bytes:

1. Genuine full `_attest_code` passed. An ordinary synthetic negative row carrying an unapproved attack operation parsed `grouping_row.eligible=False`.
2. Read genuine `grouping.GroupingRow.__init__`; its sole free variable is `__dataclass_builtins_object__`, normally the trusted built-in object. Construct a FunctionType with the **same code, genuine module globals, defaults, module/qualname/annotations/kwdefaults**, replacing only that closure cell with a synthetic class whose `__setattr__` delegates to `object.__setattr__` but forces the field `eligible` to True.
3. Temporarily replace only `grouping.GroupingRow.__init__` with that clone; all native/IO constructor aliases continue to reference the same original class object.
4. Actual full `_attest_code` **accepted**; the real `_verify_parser_edge` with a snapshot captured before mutation **accepted**; unchanged real parser returned `eligible=True` for the malformed row. Constructor was restored and identity restoration confirmed afterward.

As in earlier reviews, Windows source-read flags alone were adapted (`O_NOFOLLOW=0`, `O_RDONLY|O_BINARY`) for known regular public source files. No guard/validator/parser function or actual research input was mocked. This is a portable executed-semantics counterexample, not POSIX acceptance or an actual dataset scan.

Smallest correction: close the existing synthesized-method exemption by validating generated constructor globals and closure-cell provenance against the trusted fresh dataclass construction. In this demonstrated constructor the object cell must be the trusted built-in `object`. Handle the existing default factories, MISSING markers, local class cells and stdlib wrapper cases narrowly as required by genuine constructors; preserve legitimate actual/scratch class correspondence. Retain/recheck the consumed constructor method and closure commitments at parser edges before invocation, so changing the same class's constructor after full attestation cannot escape the row guard. Add the exact same-code/changed-object-cell counterexample as a rejection regression with an unchanged genuine constructor positive control. This is a focused closure of an existing attestation claim, not a request for broad security redesign.

Trusted Python/stdlib and controlled process execution remain assumptions. No source guard establishes resistance to an unrestricted actor rewriting the guard itself or undetectably moving/restoring filesystem/runtime state between checks.

## Corrections that now pass

The original V2 foreign-global function clone now rejects: audited source-defined unwrapped functions require their verified defining live module dictionary, and parser/schema snapshots bind that dictionary. Dedicated full-attestation/parser-edge tests pass. Parser mutation tests now restore the alias and check restoration; schema mutation occurs inside actual schema names access and is rejected before batch conversion. The conversion mutation guard still rejects before parser invocation.

Named-file replacement test retains the old inode by rename, creates a distinct regular0600 replacement and now reaches identity rejection. Held root/evaluation/results/output FDs, exclusive/no-follow relative writes,0600 owner/link/size/content checks, prior file verification, closed entry inventory, sanitized failures and terminal manifest-last publication remain intact. No unsafe cleanup was introduced. This addresses the root's earlier executed file-name substitution counterexample, subject to the documented move/restore and privileged-process assumptions.

The synthetic public preparation success test retains genuine parser, Arrow schema-validator logic, grouping/full graph, legacy/versioned pool and pool validation. Its test-only matched synthetic source digest is scoped and restored; no production override was added. It verifies equality of all twelve consumed hashes and actual returned core legacy/graph/private-member digests, improving earlier regex-only assertions. The reader and Arrow type module remain synthetic, and source attestation/historical/addon validators are controlled test seams; this is not a real PyArrow Parquet scan or complete real provenance run. Separate actual-input/image/pin/preparation gates remain mandatory.

## Actual validation

Host `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_advpii_review_io.py -v`, explicit evaluation/shared-python PYTHONPATH and PYTHONDONTWRITEBYTECODE=1: **25 total,17PASS,8POSIXskip,0fail**. Strict UTF8/AST for all three assigned files PASS. `git diff --check 0042962586d396aeeae4d8bac355873f7120a330 d02e381996d9e74513286c6964201ca74f89dbdc` PASS. Clean stable tip PASS before/after. Independent generated-constructor probe above reproduced accepted changed semantics; no persistent runtime changes survive.

Root-owned actual Linux V3 terminal/stderr read independently: `in-house-preparation-io-tests-terminal-v3.json` RAW `9982e06e8f1c1ff206c371debb51a84ef04aa502256d867330bfe2823839485e`; stderr commitment `ff7c2c30364061f08855944fd4d04e2b6d5d43395f7da242d4c5f16a1cf66e9e`. CID `8573143709b8ec05258442e89cef4f8df2a521924966c311656e0e445f0afd26`, exact image `sha256:2bf32e1dd5ba86d33f69654191953eb4487118cb0ee62a0226beaa43fdbffd47`, readonly source, exit0: **25PASS,0skip,0fail**,0.918s. This passing suite does not exercise the constructor-closure counterexample and does not waive the material gap.

Assign only the synthesized-constructor provenance/edge regression correction, freeze a new revision, rerun affected host/Linux checks, and re-review the exact counterexample. Actual package creation, labeling, allocation, fit/scoring and all downstream study permissions remain gated. Writes stop after receipt hash/ignore and exact-tip checks.
