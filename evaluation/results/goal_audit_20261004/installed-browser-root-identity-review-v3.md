# Installed-browser sampler test-only review v3

Verdict: CLEAR for the prior v2 test-fixture/exception-hierarchy blocker. Actual Linux/psutil and installed-browser execution remain mandatory and unverified here. No prior failure or performance claim changes.

Frozen772d890e243b35669977aa2cf746995a1622f5c8, parentade933dd35dcf449a289af991925937554d1f88a, clean codex/browser-sampler-root-cache at D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project. Read the test-only diff, changed test source, author handoff and earlier review context. No sampler/source/guard/workload/protocol change in this commit.

Renderer and utility fixtures now carry cached info.cmdline, matching the interface used by actual discovery. The fallback Error is a dedicated Exception subclass and NoSuchProcess derives from it; arbitrary AttributeError can no longer be swallowed by the psutil.Error catch. Added regression invokes actual discovery with a malformed missing-info fixture and requires AttributeError propagation. Thus the prior strict-hierarchy counterexample is covered without relaxing root/child identity checks.

Actual command C:/Python313/python.exe -B extension/test/installed-browser-resources.test.py:24PASS,0SKIP,0FAIL (0.014seconds), using corrected faithful fallback because host psutil remains absent. These are synthetic logic tests, not actual Linux process or psutil validation. Root owns the required Docker/build/browser V8 checks. No install, Docker, network/browser/service/model/data/prompt or Git/source mutation occurred.

Sampler Git blob bytes from ade933dd and772d890e were compared directly and are identical (14922bytes). Both current files pass strict UTF-8/AST parsing; scoped diff whitespace check passed and checkout clean. Canonical LF source SHA256:

- extension/test/installed-browser-resources.py:07d6ffbb9228fdb773c8eb534620562f941c502db4aa114bfef8a180908ce5c2
- extension/test/installed-browser-resources.test.py:723569c0d93b43d7c110be31f841436024f7333033f2d94d1ad3a4777058cf31

Metadata correction: browser-sampler-test-fix-handoff-v1.md actual SHA444bccf3c91a916dcd0bf0c339d1dc2b6e186ac1a270440790b9f7f773621e24 matches the supplied receipt pin. Its claimed test source LF SHA7fd6... is incorrect; independent Git blob SHA and canonical-LF worktree SHA both equal723569c0... above. Use this actual source commitment for image/run freeze; preserve the mistaken handoff unchanged as historical evidence. This discrepancy does not invalidate the inspected test correction but must not propagate into executable source bindings.

Both earlier BLOCK receipts remain immutable. V7 exact role/cause is still UNKNOWN; no success, classification quality, readiness/resource, deployed compatibility or performance claim follows. Prior cached-root source correction remains accepted within its focused scope; this test-only revision adds no broader omissions. Review writes stopped; token telemetry unavailable.
