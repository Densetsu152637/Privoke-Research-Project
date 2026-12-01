# Operator plan: private fixture-protection add-on build

This wrapper builds only the reviewed synthetic fixture's provisional protection-key add-on. It does not allocate source data, read the existing protected-union artifact, combine protection sets, prepare packages, fit a model, score examples, or change a serving model. Professor confirmation remains pending.

## Fixed execution inputs

- Source checkout: `feat/dev-testing` at `b9f14c91c1293936b13e6c6f018e574b7bb76211`.
- Wrapper: `evaluation/results/goal_audit_20261004/run-fixture-addon-v1.py`; it has no arguments, alternate pins, policy override, or caller-supplied paths. Feed it to the container's `python -B -` on standard input; the wrapper file itself is not mounted into the container.
- Ordered Compose files: `docker-compose.yml`, `evaluation/compose.tests.yml`, then `evaluation/results/goal_audit_20261004/compose.fixture-addon-private-v1.yml`. Only the `evaluation-tests` service is selected, with `--no-deps`; no runtime/model/update service or data overlay is included.
- Fixed output inside the container: `/workspace/evaluation/results/contextual-fixture-addon-v1`, on the named volume `privoke-research-fixture-private-20261004-v1`. The overlay uses `volume.nocopy: true` so the host's results directory is not copied into this private mount.
- The pre-existing read-only `/workspace/evaluation` source mount supplies the fixture. The overlay adds read-only absolute host binds for only the rubric and review metadata at their corresponding `/workspace/paper/research/` paths; paper files are not baked into the evaluation image.
- The wrapper pins the source revision and exact raw input/helper SHA-256 values. The adapter itself applies the reviewed CRLF-to-LF canonicalization only to fixture and rubric, validates their frozen canonical digests and the raw review digest, rechecks snapshots/source code, uses its fixed `DEFAULT_POLICY`, and writes the artifact, pure receipt, and I/O manifest.

## Root preflight, invocation, and post-checks

Before creating or using the named volume, root should verify that the requested checkout is at the exact source revision and has no uncommitted changes to the pinned code or inputs; confirm the three fixed input paths and all seven approved raw SHA-256 commitments without displaying input contents; confirm the selected service resolves to image ID `sha256:2bf32e1dd5ba86d33f69654191953eb4487118cb0ee62a0226beaa43fdbffd47`; and confirm named volume `privoke-research-fixture-private-20261004-v1` does not already exist. Use the same fixed Compose project directory and project name below for image and volume inspection. If any preflight check fails or the volume exists, stop and request a newly reviewed versioned wrapper/overlay/output name. Do not rebuild or pull images for this operation.

From the repository root, the intended invocation is:

```powershell
$ComposeFiles = @(
  '-f','docker-compose.yml',
  '-f','evaluation/compose.tests.yml',
  '-f','evaluation/results/goal_audit_20261004/compose.fixture-addon-private-v1.yml'
)
$ComposeIdentity = @('--project-directory','D:/Git Repositories/Privoke-Research-Project','-p','privoke-fixture-private')
Get-Content -Raw evaluation/results/goal_audit_20261004/run-fixture-addon-v1.py |
  docker compose @ComposeIdentity @ComposeFiles run --name privoke-fixture-addon-build-v1 --no-deps -T --pull never evaluation-tests python -B -
```

The wrapper prints only a fixed-schema aggregate record: build status, source/helper commitments, artifact/receipt hashes, actual key-set counts, scope and the provisional-review status. On failure it emits an allowlisted exception class and fixed message, never exception text. The fixed container name `privoke-fixture-addon-build-v1` is distinct from the private volume name. Do not add `--rm`: retaining the completed container lets root record its container ID and inspect its exact exit state, image ID, and mounts. A nonzero exit is a failed build; preserve the container, volume and logs for review rather than retrying into the same output.

After a successful run, root should inspect the retained container's actual terminal state, image ID, and mounts, then verify the returned aggregate record against the three private files. From a second one-off container attached to the same volume (again with `--no-deps --pull never`, without `--build`), confirm the output directory is a real nonsymlink directory with mode `0700`, and each of the three expected outputs is a regular nonsymlink file with mode `0600`; compute each file's SHA-256 and compare it to the wrapper's artifact, pure-receipt, and I/O-manifest hashes. Inspect only allowlisted metadata fields from the two receipts—status, source revision, raw/canonical input hashes, helper hashes, counts, scope and provisional/Professor status—and never parse or display the artifact's key lists. Do not copy the volume to the host. Preserve the aggregate operator record on the host in the ignored goal-audit directory. Keep the private volume intact for a separately reviewed next stage; this build alone does not authorize union, source scanning, review-package construction, allocation, fitting, or scoring.

**Review checkpoint:** the first operator draft was blocked because its Compose service did not pin the reviewed image ID, left project identity implicit, and used `--rm`, preventing exact completed-container inspection. A later preflight attempt failed before container or volume creation because the installed Compose CLI rejects `--no-build` for `run`. This revision omits `--no-build` (and does not supply `--build`), pins the full evaluator image ID, fixed Compose identity, reviewed private-volume name, and a separate fixed container name; it retains `--pull never`, keeps the completed container, and specifies digest/mode/type comparisons. It remains unexecuted and must receive root's independent CLEAR before any actual input is captured.

The overlay sets no network, drops capabilities, applies `no-new-privileges`, makes the container root filesystem read-only, uses bounded CPU/memory/PID/tmpfs resources, retains the evaluation source as read-only, and directs writes only to the fresh named volume. The wrapper and overlay have not been executed here. Root owns image/mount/volume preflight, the actual private build, and post-run verification. Windows ACL privacy has not been established; the builder fails closed on Windows and must run only in the reviewed Linux container.
