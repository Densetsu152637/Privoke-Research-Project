# Synthetic UID 65534 reader proof

This separate harness checks the publisher module's byte-reader boundary against two fixed synthetic files. It does not create review rows, use original training examples, invoke the full publisher, fit a model, or connect to a live catalog or RPC service. The input bytes are fixed literals: `synthetic original training text` (32 bytes) and `{"kind":"synthetic training manifest"}\n` (39 bytes). Their SHA-256 values are pinned in the Compose command.

Before seeding, ROOT must confirm that the named Docker volume does not exist. The seed service uses only the pinned evaluator image, no network, a read-only root filesystem, dropped capabilities plus `CHOWN`, and a single fresh volume. It rejects a nonempty or non-root-owned volume root; creates only the two exact files with mode 0600; verifies each file's type, size, link count and UID; then transfers the directory owner to UID 65534 last. The seed container and volume are retained for inspection.

The reader service mounts only that volume read-only at `/synthetic-train`, runs as UID/GID 65534 with all capabilities dropped, no network, and a read-only root filesystem, and imports the pinned publisher module from its read-only worktree mount. It calls `verify_train_reader` with both expected hashes and prints only a fixed status, lengths and those public synthetic hashes. ROOT must compare the actual source signature and import dependencies before execution; this design assumes `verify_train_reader(path, *, expected_train_sha256, expected_manifest_sha256)`.

Suggested sequence, from the repository root, after resolving this Compose model and reviewing the two literal fixture bytes:

```powershell
docker compose -p privoke-publisher-reader-synthetic-20261005-v1 -f evaluation/results/goal_audit_20261004/compose.publisher-reader-synthetic-v1.yml config --services
```

1. Check volume absence and retain the operator evidence.
2. Run `docker compose -p privoke-publisher-reader-synthetic-20261005-v1 -f evaluation/results/goal_audit_20261004/compose.publisher-reader-synthetic-v1.yml run --name privoke-publisher-reader-seed-v1 --no-deps -T --pull never synthetic-reader-seed` without `--rm`.
3. Authenticate the seed's fixed-byte hashes and ownership/mode summary.
4. Run `docker compose -p privoke-publisher-reader-synthetic-20261005-v1 -f evaluation/results/goal_audit_20261004/compose.publisher-reader-synthetic-v1.yml run --name privoke-publisher-reader-check-v1 --no-deps -T --pull never synthetic-reader-check` without `--rm`.
5. Retain both containers and the volume after recording the reader's metadata-only receipt. Do not use this synthetic receipt as evidence of the real flat-file reader or real publication; those require a separately authenticated UID 65534 read of actual prepared bytes and a separately gated publication.

The harness is only a byte-reader permission and digest proof. It does not establish training-row validity, actual UID 65534 reading of real prepared bytes, successful publication, or model quality. No actual train file, source data, candidate artifact, Docker command, or model fit was accessed or run to prepare this recipe.
