# Independent review: pinned AdvPIIBench download boundary

**Verdict: CLEAR for the one-off pinned download attempt, subject to the existing root-owned container/source-revision checks.** This review inspected code and synthetic fixtures only. It did not execute the transport, open a Parquet artifact, parse candidate rows, or access evaluation partitions.

## Reviewed inputs and reproducibility

- `download.py`: SHA-256 `b8865dde585cef9fe0b633bd96a61fa29e92db6fe46d356eb4aeac95e7949f31` (matches the frozen boundary scope).
- `test_download.py`: SHA-256 `a8a4bb3aab44202e882538db14e94faa5811a3e9a45612cdd35bc3e4977b4b37` (matches the frozen boundary scope).
- Source-audit manifest: `c6506b40c8c5f94d4c8634f0cb212cf1de5cb10a91bf924c059eacdbd85d2e3b`; canonical-LF protocol: `3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf`; canonical-LF rubric: `203f37b4c77789a0f9c0838905954b9e1b76acf4f7906ab7717849e94616fcd7`. All recomputed to the frozen values.
- Synthetic command: `C:\Python313\python.exe -B evaluation/results/goal_audit_20261004/advpii-download-boundary-v1/test_download.py -q`; **8 passed**, no skips.

## Boundary findings

The transport target, repository revision, file path, byte limit, expected SHA-256, and input commitments are constants. The CLI cannot override them. `validate_inputs` verifies the source-audit bytes and protocol/rubric canonical-LF hashes before `opener.open`; no remote code is imported. The supplied execution revision is format-checked and recorded, but intentionally is not self-verified by this script, so the root operator must confirm it matches the actual execution checkout.

Redirects are revalidated for HTTPS, allowed Hugging Face hostnames, default/443 port, and absence of user-info. Successful records retain the fixed source URL and final hostname, not redirect URLs or signed query strings; failures expose only exception class. HTTP status, optional Content-Length, identity Content-Encoding, bounded 65,536-byte reads, one-byte oversize detection, exact final size, and full SHA-256 are checked before publishing `source.parquet`. Parsed row buffers and inference counts remain zero.

Output is constrained below the container-derived repository `evaluation/results`, rejects existing paths and symlink components, and creates a fresh directory. The partial file and manifest use exclusive creation; failed transfers preserve only the bounded partial and a failed manifest, without creating `source.parquet`. These checks are appropriate for the planned single-writer isolated container. One narrow hardening opportunity remains: on POSIX, `Path.rename` can replace a destination created concurrently after the preceding `.exists()` check. The fresh output directory and single-writer/network-isolated execution make this a low-likelihood race, but a no-replace promotion primitive would make the no-overwrite invariant atomic if concurrent host-side mutation is in scope.

## Limits

No HTTP request or actual container execution was performed. Therefore server redirect behavior, actual payload length/hash, path behavior in the target image, and source-revision binding remain unverified. The audit metadata itself states the LFS digest is only a metadata commitment until the full download hash verifies. Download completion authorizes no structural scan, parsing, annotation, training, or evaluation; those remain separately gated.
