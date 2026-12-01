# One-off pinned download boundary: review checkpoint

Prepared only; **no actual network or Parquet download executed**. Owned files are `download.py`, `test_download.py`, and this scope note. Root must review before running the boundary. Source audit, protocol and rubric are approved inputs, not authorization to skip subsequent structural-scan/review gates.

`download.py` SHA-256: `b8865dde585cef9fe0b633bd96a61fa29e92db6fe46d356eb4aeac95e7949f31`.

`test_download.py` SHA-256: `a8a4bb3aab44202e882538db14e94faa5811a3e9a45612cdd35bc3e4977b4b37`.

## Frozen commitments and interface

Required CLI: `--source-audit --protocol --rubric --output --source-revision`. Require `PRIVOKE_EVAL_IN_CONTAINER=true`; host tests mock that environment only around synthetic transport failures. CLI has no URL, expected-byte, expected-hash, resume or revision override. The supplied source revision must be lowercase full Git SHA; root must confirm it is the actual execution checkout. The script records it without invoking Git itself.

Audit bytes SHA `c6506b40c8c5f94d4c8634f0cb212cf1de5cb10a91bf924c059eacdbd85d2e3b`; protocol canonical LF SHA `3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf`; rubric canonical LF SHA `203f37b4c77789a0f9c0838905954b9e1b76acf4f7906ab7717849e94616fcd7`. Metadata must bind exact repo/pin/file/license/104,728-row count, 4,258,476 bytes and full-file SHA `e97f6a32132e7fa058919798c030fca54aaad3318c47954d281717a435bfeb69`.

HTTPS URL is derived from the fixed HF pin. Redirect handler rejects HTTP, non-443 ports, credentials and hosts outside exact `huggingface.co`/`hf.co` or their dot-suffix subdomains. Redirect signed queries are never recorded. Only final hostname appears in successful receipts. No remote source code is imported. Download status must be 200, declared Content-Length exact if present, Content-Encoding identity. Stream writes at most the expected size in 65,536-byte chunks, then reads at most one extra byte solely to reject oversize. Full SHA and exact length must pass before the staged file becomes `source.parquet`.

Fresh output must be below repository `evaluation/results`, with no symlink path component; existing directories are rejected. The script uses exclusive staged/manifest writes. A failure retains staged partial bytes, writes `status=failed` plus exception class only, and never publishes a completed artifact. Unsafe-output/container preflight failures do not create an output receipt. No exception text/signed URL is printed. A successful manifest binds source/script/input commitments, actual byte hash, HTTP status/host, UTC timestamps, zero parsed row buffers and zero inference. No automatic retry/fallback/cache/resume; preserve any failure and ask root to review before another fresh attempt.

## Synthetic checks actually run

`C:/Python313/python.exe -B evaluation/results/goal_audit_20261004/advpii-download-boundary-v1/test_download.py -q`

**8 tests PASS**, no skips/network: finite payload, truncation/oversize/digest rejection, header/status/encoding pre-body rejection, finite numeric commitments, malicious/downgrade host and actual redirect-hook rejection, wrong audit and fresh/output confinement rejection, exception privacy, retained truncated partial/no completed file, container requirement, mocked symlink rejection. Tests use BytesIO and temporary fixtures, never loosen production CLI constants. Host imports compile both files without bytecode output.

Limits: no actual delivery/server behavior or container path execution verified yet; DNS trust follows normal HTTPS PKI for allowed HF domains. Root owns the network/container run and verification of execution revision/manifest. Downloading a hash-verified file authorizes no parsing, labels, component scan, fitting, models or inference by itself. No tracked changes, actual dataset rows, Docker/native calls, models or final data accessed. Token telemetry unavailable.
