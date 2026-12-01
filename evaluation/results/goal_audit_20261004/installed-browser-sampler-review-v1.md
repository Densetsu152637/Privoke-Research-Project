# Independent review: installed-browser sampler diagnostics v1

Date: 2026-10-04. Review scope: source changes from base `61f12995dbcd3df0b72ebdd4361b62e451670472` through `1e081099fd1dbdb0e503455a6e3619b15b2959ab` in `D:/Git Worktrees/presence-fuzzer/Privoke-Research-Project`, branch `codex/browser-sampler-diagnostics`. Verdict: **CLEAR for the bounded diagnostic change**. This does not validate an installed-browser run or runtime acceptance.

## Findings

The change preserves the existing five-second exact PID/start-tick startup gate and the sampler lifecycle/resource requirements. Before waiting, the runner places expected supervisor and detector role/PID/tick identities in a private failure receipt. On timeout, it records bounded role-identity counts and at most 64 distinct PID/tick pairs per expected role, without process command text or environment. After sampler reaping, it records the close code/signal and a separate sidecar hash/status/count plus sanitized exception type and at most 12 basename/function/line frames. A missing or malformed sidecar is still a failure; successful diagnostics do not relax evidence checks.

The sidecar reader rejects symlinks by `lstat`, opens with `O_NOFOLLOW` where supported, then requires a regular file. It checks size before parsing, reads at most 8 KiB + 1 byte, uses fatal UTF-8 decoding, rejects duplicate object keys, validates the closed schema and safe frame characters, and does not expose file/parser errors from the reader. This ordering bounds parsing and addresses the sidecar trust boundary. The reader also rejects directories in a direct probe.

I found no material guard weakening or diagnostic content leak in the reviewed diff. The only validation limitation is that creating a symlink in this Windows host probe failed with `EPERM`; the Linux-target `O_NOFOLLOW` path was source-reviewed, not exercised locally. The generated runtime protobuf test is skipped because extension npm/generated-codec dependencies are absent. No browser, Docker, runtime, model, dataset, or network was used.

## Checks

- `node --check` on the runner and both assigned JS files: PASS.
- `node --test extension/test/installed-browser-evidence.test.mjs`: 20 pass, 0 fail, 1 skipped (generated runtime protobuf dependencies unavailable).
- `python extension/test/installed-browser-resources.test.py`: 16 pass.
- Direct regular-file and directory sidecar reader probes: directory rejected as non-regular. Symlink probe unrun after host `EPERM`.
- Worktree clean at reviewed tip; `git diff --check` clean.
- Read accepted prior resource review V3 only as context: `installed-browser-resource-review-v3.md`, raw SHA-256 `7af5d7f74c8b83fc0ad4a1ababc26b8168fcb516aed19730adf43700c2cedae0` (different workstream/revision; not validation of this tip). Diagnostics design note SHA-256 `f9c8feCD71FAAB123E4A06AA1696F8EB4380D536CC67617F2A0A6D9A6067AEE7`.

## Reviewed source hashes

Canonical LF SHA-256 (raw SHA-256 in parentheses):

- `evaluation/run-installed-browser-capture.mjs`: `9a2085f383544571834d54360edd8752dc4f08438408d8567a95c4acff1e5b0b` (`adeeeced3d089e59f76002d2868c98a42f7b89685cff6a39b5411bee80c4f359`)
- `extension/test/installed-browser-evidence.mjs`: `80fcbc69a347542178386b7426c4416d7317f0cf6cdff16ad9337cb95d844653` (`e81a2b91360b45c618accce95bd410e9f74bd0347bf4de94db2982cf0fab8e6b`)
- `extension/test/installed-browser-evidence.test.mjs`: `03edd32a92b9dea56f1184e68c967b784d4fd78cfd1b13a633e2e27360823adf` (`a7b58541b25248505280cccc6e2db09cbbb535a198638aea5a55afee8ccf2351`)
- `extension/test/installed-browser-resources.py`: `c693bd683a461148f4952847c44bc2f4667772f0607cadfc099f6ffc53a7984d` (`a64344965577387e4f77a380c67f75614608cd53aeb1d95012faecc4484a3ab0`)
- `extension/test/installed-browser-resources.test.py`: `74356292a76ed6d59b0973e923d69f4a9f3e475725ced1a96cedffdf9f8e2001` (`0571ca6294e6fa4f60963fb7f48528dfd9f83536e7f908ca81b314758c8e069b`)


