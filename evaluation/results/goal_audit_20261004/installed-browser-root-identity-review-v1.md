# Installed-browser sampler root identity review v1

Verdict: BLOCK on one bounded required-root discovery gap. The reviewed argv correction itself resolves substring/root-child confusion; it does not establish why V7 failed or a successful installed-browser measurement.

Stable revision da9794259438b817869ebfc0d858637ba57371f5, base4c55e34fd81b401cf88a67ff7b090e3f20726d9b, clean codex/browser-sampler-root-identity in D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project. Full two-file diff and sampler/tests read; protocol resource/process paragraphs, startup wait and aggregate evidence consumers inspected.

Canonical LF SHA256:

- extension/test/installed-browser-resources.py:5f5e4e362bd14e2d7a82d9bab2bbdd4b8be204930fdf192ab82e1ea2c5996d98
- extension/test/installed-browser-resources.test.py:214b9e4800361e4e1134b78cb3565b5beea519d75c0994474650196d852c371d

## Material finding and smallest correction

P2, sampler lines62-71 and171-176: root discovery calls process.cmdline() again after process_iter cached enumeration-time argv. If an already enumerated exact-profile root vanishes or its command becomes unreadable at that point, the caught psutil.Error/OSError silently removes its root/included identity. The subsequent sampler sees no Chromium role and skips it without a fatal required-root error or race count. This predates the current argv parsing correction but remains material to the stated acceptance that confirmed profile root exits/reuse stay fatal and only confirmed non-root children may be dropped.

Independent source-shaped probe used an enumerated process with pid21, cached info.cmdline ['/usr/bin/chromium','--user-data-dir='+str(profile)], cached creation identity21.0, and cmdline() raising a NoSuchProcess-shaped exception. Actual _browser_process_ids and _processes ran; neither was replaced with expected roots. Result: exact cached argv matched root=True, returned rows0, race counts{}, no exception. This used an explicitly labeled synthetic exception hierarchy because host psutil is absent; it proves the inspected branch behavior, not actual Linux kernel/process behavior.

The startup wait in run-installed-browser-capture.mjs:609-612 checks only supervisor/detector owned identities. installed-browser-evidence.mjs:383-397 requires some Chromium role samples and valid aggregate metrics, not continuity of each enumerated profile root. Those checks do not turn this silent discovery loss into a guaranteed terminal error, particularly if earlier valid Chromium samples exist.

Smallest repair: classify known roots from the enumeration-time cached exact argv before a second live read can erase their role; retain those root IDs through validation so disappearance, unreadability or role change reaches a fatal required-root path. Keep actual fresh command/profile/creation/start-tick checks and descendants; do not broaden race omissions. Add a consumer regression invoking both real functions with cached exact root argv and fresh cmdline NoSuchProcess (and unreadable live root), requiring fatal failure. Root owns author assignment; no reviewer source changes.

## Cleared correction scope and actual checks

_browser_match now uses executable basename chrome/chromium, parsed argv, exactly one equal user-data-dir, and excludes --type or --type= children. Spaces and paired arguments work without splitting argv. Prefix collisions, duplicate user-data-dir options and missing option values reject. All recursively discovered descendants remain included for sampling; only main profile roots are flagged. Existing termination policy keeps required supervisor/detector and classified root exits/reuse fatal, while confirmed non-root child races are counted and omitted. The new tests exercise actual root discovery and actual sampler for root/child cases, rather than only patched expected root sets.

Host command C:/Python313/python.exe -B extension/test/installed-browser-resources.test.py:20PASS,0SKIP,0FAIL (0.019seconds). IMPORTANT: Python3.13 has no psutil. The test file silently installed its own fallback stub; these20 passes are synthetic logic tests, NOT real psutil validation. No dependencies were installed. Independent actual _browser_match seven argv cases passed: exact root, spaced paired path, prefix collision, paired child --type, duplicate profile option, missing profile value and wrong executable. The first exploratory edge assertion used POSIX strings against Windows Path representations; rerun used str(Path(...)) consistently and passed. No source defect is claimed from that host-path mismatch.

Full scoped diff whitespace check passed. No Docker/live/browser/model/data/prompt/environment dump or Git/source writes occurred. Mandatory central Linux test with actual psutil remains unrun here. V7 failing PID/role remains UNPROVEN; manager reports0 cold decisions/0RPC, which this correction does not reclassify or promote. No workload, guard, protocol or attribution changes are authorized by this review. Writes stopped; token telemetry unavailable.
