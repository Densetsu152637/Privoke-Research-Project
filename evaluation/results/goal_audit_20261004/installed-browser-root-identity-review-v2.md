# Installed-browser cached-root review v2

Verdict: BLOCK on a bounded test-fixture/exception-shim defect. The prior material cached-root source gap is resolved; no further sampler implementation defect was demonstrated in this focused recheck.

Frozen ade933dd35dcf449a289af991925937554d1f88a, base4c55e34fd81b401cf88a67ff7b090e3f20726d9b, clean codex/browser-sampler-root-cache at D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project. Reviewed correction against da9794259438b817869ebfc0d858637ba57371f5 and earlier v1 receipt fa25b23c5a257c76dc7bdb3712cad12bc23198bf6719cc856bb4c8267d073c52; full scoped source/diffs/tests and resource protocol/consumer context retained.

Canonical LF SHA256:

- extension/test/installed-browser-resources.py:07d6ffbb9228fdb773c8eb534620562f941c502db4aa114bfef8a180908ce5c2
- extension/test/installed-browser-resources.test.py:a13e1aa0e16e6f46cf700668cdf21e81f6a2740762a7d2659576b59c96738b31

## Source correction verified

_browser_process_ids lines64-73 now reads process_iter cached info.cmdline, preserving exact known profile root classification through a failing fresh command read. It includes root PID before recursive child lookup, so child-discovery failure cannot erase the root. _processes then retains its existing creation-time, start-tick and fresh command/profile checks; required root NoSuchProcess remains fatal. Required supervisor/detector paths and counted nonroot race policy are unchanged. Parsed single user-data-dir, executable basename and --type child exclusions remain as previously reviewed.

Independent original v1 reproducer: cached exact profile argv/creation21.0, root.cmdline raises NoSuchProcess-shaped exception, before stat returns absent. Actual discovery retains roots/included={21}; actual sampler now raises RuntimeError rather than returning zero rows/no races. Two further actual sampler probes with same cached root and fresh command changed to child --type or wrong profile both fail fatally. Probes used a faithful synthetic Error base with NoSuchProcess subclass, not real psutil/kernel interaction; neither discovery nor sampler was replaced with expected roots.

## Remaining test blocker

P2, test file lines219-220: test_browser_process_ids_use_only_main_profile_process_as_root constructs renderer and utility SimpleNamespace objects without info. Discovery now reads process.info for every enumerated process. Host fallback line28 sets stub.Error=Exception, swallowing the resulting AttributeError; actual psutil.Error is a dedicated exception base and does not catch arbitrary AttributeError. Thus the23-test host pass masks a test that will fail with real psutil.

Independent reproduction invoked the actual existing test method while replacing only psutil.Error/NoSuchProcess with a faithful dedicated exception hierarchy. Actual _browser_process_ids raised AttributeError because child fixtures lack cached info. No expected-root monkeypatch or source edits were used. Smallest fix: give both child fixtures cached info.cmdline as real process_iter provides; define fallback Error as its own Exception subclass and NoSuchProcess as its subclass, preventing unrelated test bugs from being swallowed. Re-run the strict-shape host suite and root actual Linux/psutil suite before integration. This is a test-only acceptance blocker, not a demonstrated production failure of the root-cache correction.

Actual command C:/Python313/python.exe -B extension/test/installed-browser-resources.test.py:23PASS,0SKIP,0FAIL (0.015seconds), using the existing fallback stub because psutil is absent. The separate faithful-hierarchy test fails as documented. Full scoped diff whitespace check passed; worktree clean, source writes stopped. No installation, Docker/live/browser/model/data/prompts/environment dump or Git mutation occurred.

The supplied startup path extension/test/run-installed-browser-capture.mjs does not exist at this stable checkout; the actual consumer remains evaluation/run-installed-browser-capture.mjs. Its startup identities bind supervisor/detector, while installed-browser-evidence.mjs383-397 enforces required role/aggregate metrics. No consumer change is proposed here. V7 failing role/cause stays UNKNOWN; no failure reclassification, success/performance or workload/protocol claim. Root owns actual Docker and integration. Token telemetry unavailable.
