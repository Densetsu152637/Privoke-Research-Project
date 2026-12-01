# Independent contextual fixture-protection I/O review v1

Verdict: **BLOCK** on two material trust/output-boundary defects at immutable `2f21042fc3b50637da0bfd5895ae6c46555a2c1a`, parent `803794915aa9305c889e2f90b9ad9bd067218bf4`, branch `codex/contextual-fixture-protection`, clean checkout `D:/Git Worktrees/contextual-fixture-protection/Privoke-Research-Project`. Configured gpt-6.1-sol Specialist/high, balanced ceiling. No production source edits. This is bounded I/O review, not authorization for actual protection/package/data operations.

## P1 — recorded helper hashes do not attest the imported code

`_code_hashes` / `_verify_code` (adapter lines218–237) capture/hash files beneath the caller-supplied project root, but do not associate those files with the adapter, pure builder, grouping or normalizer modules/functions executing in this Python process. The imported `build_fixture_addon` is called at lines372–375 with hashes of those unrelated pathname files. Import checkout A and pass project root B: if B contains trusted but different helper bytes, the check passes while A’s code derives keys, and the artifact/receipts claim B’s helper identity. This can falsely attest normalization/key generation or validation. The current POSIX successful test setup explicitly hashes comment-only helper/adapter files while executing the real imported code, so it does not cover production source attestation.

Independent narrow synthetic source-boundary probe called the real `_verify_code` with bounded-capture results for another synthetic root (four source captures). It accepted those expected hashes despite the actual imported adapter belonging to the reviewed checkout. This was a mocked capture-boundary probe, not a real filesystem/private-mode execution claim. The defect is also directly evident from the complete two-file source and import flow.

Smallest correction: bind the actual imported adapter/builder/grouping/normalizer sources and objects to the host-trusted source files/hashes before any fixture decode or builder invocation, then retain bounded source captures/rechecks. Reject unrelated imported helper code rather than accepting root-path self-attestation. Add a checkout-shadow/import-source mismatch test which fails before decoding/building, plus a positive test hashing actual imported helper source instead of comment-only placeholders. Do not broaden policy/default pins.

## P2 — output directory substitution redirects a successful write

`_create_private_output` (lines266–282) verifies0700 but closes its output-directory descriptor. `_exclusive_write` (lines285–307) then opens absolute child paths; O_EXCL applies only to the final filename, not the parent directory. The build sequence (lines385–399) never rebinds output-directory identity/ancestry after creation or after writes; subsequent rechecks concern inputs/helper code only. A replacement symlink at the owned output directory redirects artifact/receipt writes outside the approved results boundary.

Root-operated actual POSIX probe used the real `_safe_output_directory`, `_create_private_output` and `_exclusive_write` without OS/mode mocks. It created a fresh TemporaryDirectory-owned results child, renamed that child to a saved owned name, replaced its former path with a symlink to another fresh TemporaryDirectory-owned directory, and invoked the actual writer. Aggregate evidence confirms: created mode0700=True; symlink=True; file outside approved results written=True; original saved directory empty=True; output file mode0600=True; writer hash matches=True; one synthetic file; zero fixture/dataset reads. Therefore file privacy modes alone do not prove output destination identity. The complete builder was not executed by this probe; its absent postwrite destination guard is a source finding.

Probe execution belongs to root, not this reviewer. Probe V1 failed container mount setup before Python; retained separately. Probe V2 produced the committed aggregate JSON confirming the counterexample. Exit zero in this reproducer means the defect reproduced, not acceptance. No serving/data/model path was involved.

Smallest correction: hold the verified output directory FD through publication, open fixed child filenames relative to that FD with exclusive/no-follow behavior, and compare the original output directory identity plus approved parent chain before/after writes. Directory substitution must fail without writing through the replacement path or cleaning outside the task-owned directory. Add this exact synthetic rename/symlink regression through the actual writer/build consumer. Preserve private0700/0600 checks and Windows fail-closed behavior.

## Reviewed correct boundaries and checks

Read full two new files, pure default-policy/key/receipt API, approved pure review/design/readiness metadata, fieldset-only receipt, relevant historical capture/source-recheck precedent, study amendment and applicable shared/research/coding/git/environment/evaluation instructions. All three raw bounded captures and external raw hash matches occur before input UTF-8 decode or pure validation. Fixture/rubric CRLF-only canonicalization is checked against DEFAULT_POLICY LF pins; raw review pin is retained. JSON string escape contents are preserved. Production entry point hard-selects DEFAULT_POLICY with no CLI override. Original files are re-captured with regular-file/no-symlink/reparse checks, O_NOFOLLOW, inode/size/mtime/ctime signatures and bounded reads; file growth and changed bytes reject. IO receipt separates raw/canonical/pure/source commitments. Windows refuses before sources are read, with no chmod-as-ACL claim. No additional material correction requested beyond the two above.

Independent host: `C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_contextual_fixture_protection_io.py -v` with actual checkout PYTHONPATH and bytecode disabled: **2 PASS,6 platform SKIP**, no failures,8 cases. The POSIX capture/build/privacy cases were not run on this Windows host and are not counted as passed. Strict UTF-8 decode and AST parse of both new sources PASS; two-path scope, clean tip and git diff --check PASS. No root Linux full I/O suite result is claimed. No actual fixture/corpus/protected keys/locked examples/model files were read; all exercised fixture values were synthetic and not printed.

## Immutable source and reproducer commitments

| Path | Canonical LF SHA256 |
| --- | --- |
| `evaluation/privoke_eval/contextual_fixture_protection_io.py` | `3988cf5dd73efbcfabf4066c6fc42885b0b32add5291cc7fda71daa3f8d16895` |
| `evaluation/tests/test_contextual_fixture_protection_io.py` | `8fe6f69230c913e3bba96342345749eec79248e43aff36a6d6a207993f8ba3a3` |


| Ignored evidence filename | Raw SHA256 |
| --- | --- |
| `probe-contextual-fixture-output-race-v1.py` | `2eeea46a746e2b61cfd308e6d035d3334f71fc8046b105dc7576268fa0f94d8b` |
| `contextual-fixture-output-race-probe-v1.log` | `ba3bef424339d07d4c07f1143538508e967b2731dc435c429b90bce53c083ffc` |
| `contextual-fixture-output-race-probe-v2.log` | `c471f325f7b435c39030bb09c913e8565958beec9bc049ebfa60be03fb405d79` |


These commitments bind the reviewed pre-correction revision; do not reinterpret its tests/probe as acceptance of later fixes. Future actual additive-protection construction and combined-union/full-graph preparation remain separate gated operations. Professor confirmation is pending; no ground-truth, fit, outcome or deployment claim. Writes stopped. Actual token telemetry unavailable; root owns aggregate timing/usage.
