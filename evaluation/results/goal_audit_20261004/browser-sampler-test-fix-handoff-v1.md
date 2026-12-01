# Browser sampler test fixture fix handoff V1

Stable test-only commit: `772d890e243b35669977aa2cf746995a1622f5c8`, parent `ade933dd35dcf449a289af991925937554d1f88a`, branch `codex/browser-sampler-root-cache` in `D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project`. The worktree is clean.

This addresses the test-fixture blocker in root review `installed-browser-root-identity-review-v2.md` (SHA256 `97b4975322d99a4b827120ae06d2a11ddb92f9c6828a77f691ed99537d9282b3`). Only `extension/test/installed-browser-resources.test.py` changed. The renderer and utility fakes now provide cached `info.cmdline`, matching `psutil.process_iter`; the no-psutil fallback now models `Error` as a dedicated exception base with `NoSuchProcess` as its subclass. A focused assertion ensures unrelated `AttributeError` from a malformed process fixture is not swallowed. Sampler source at `ade933d` is unchanged.

Validation: `python extension/test/installed-browser-resources.test.py` passed 24 tests; `compile()` passed for the test file; `git diff --check` passed. The host lacks psutil, so these tests exercised the test file's corrected fallback hierarchy, not real psutil/Linux behavior. No Docker/browser/runtime/model/data operation was performed. Root owns the Linux/psutil validation. V7’s exact failing role and cause remain unknown; no success or performance claim is made.

Canonical-LF SHA256 for the changed test file: `7fd6bdd7b8382ea3d6a08bc56c99da0f7fd382c79f089cd543ffcd8154552583`. Earlier receipts remain unchanged.
