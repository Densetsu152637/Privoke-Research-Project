# Synthetic UID 65534 reader proof, corrected path

The seed v1 completed and verified the two fixed synthetic files in the retained volume `privoke-publisher-reader-synthetic-20261005-v1`. The v1 reader failed because `verify_train_reader` passes its argument to `HeldDirectory`: it needs the containing directory. This v2 recipe changes only the call to `Path('/synthetic-train')`. The v2 Compose file has no seed service and declares the existing volume external, so it cannot initialize or overwrite the fixture.

The reader runs as UID/GID 65534 with all capabilities dropped, no network, and a read-only root filesystem. It mounts the existing volume read-only and calls `verify_train_reader(path, *, expected_train_sha256, expected_manifest_sha256)` with the directory and both known synthetic hashes. The command emits only a fixed status, byte counts, and the fixture hashes. The image, module bindings, import path, security settings, and masks match the reviewed v1 reader setup.

From `D:\Git Repositories\Privoke-Research-Project`, first resolve the service and confirm this model references the external retained volume:

```powershell
docker compose --project-directory 'D:/Git Repositories/Privoke-Research-Project' -p privoke-publisher-reader-synthetic-20261005-v1 -f evaluation/results/goal_audit_20261004/compose.publisher-reader-synthetic-v2.yml config --services
```

Confirm the prior seed container and volume are retained, then run a new reader container with the explicit project directory. Do not reseed or remove the earlier failed reader container.

```powershell
docker compose --project-directory 'D:/Git Repositories/Privoke-Research-Project' -p privoke-publisher-reader-synthetic-20261005-v1 -f evaluation/results/goal_audit_20261004/compose.publisher-reader-synthetic-v2.yml run --name privoke-publisher-reader-check-v2 --no-deps -T --pull never synthetic-reader-check-v2
```

Retain the v2 reader container and volume after recording its metadata-only output. This only proves the byte-reader permission and digest path on the fixed synthetic bytes. It does not establish train-row validity, UID 65534 access to real prepared bytes, real partition publication, or model quality. No actual train file, source data, Docker command, or model fit was accessed or run while preparing v2.
