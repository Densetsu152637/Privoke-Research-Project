# Final actor byte audit and external execution join

This design owns no semantic judgments. `review-actor-final-audit-v1.py` is stdlib-only, reads no source dataset or private map, changes no files and never decodes requests, responses, package records or rubric bodies. Only RAW-pinned assignment and producer-receipt metadata are JSON-decoded. All stdout is fixed status, counts, hashes and explicit false flags for semantic decoding/label truth. An externally supplied hash is a commitment, not proof of reviewer understanding or model identity.

## Capture before accepting a write

ROOT retains actual spawn/configuration evidence for the assigned canonical agent and effective model/effort. Before first page exposure, it joins that agent to the frozen chunk/logical actor/producer/ensemble, exact full inspected container ID/image/hostname, unique response volume, original input volume/subpath, source pins, security settings and initial private ownership/modes. ROOT hashes a closed metadata execution-join receipt only after independently comparing actual observed evidence. Planned names and a nonempty identifier do not establish a join.

ROOT records delivered page ranges/counts/hashes from actual actor delivery, without public prompt bodies, and verifies complete nonoverlapping coverage of the assigned150 records (96 for index80). It must preserve failures/truncation and cannot default full-prompt/blinding attestations. Actual actor writes explicit semantic JSON through its own CLI stdin. Capture safe returned stdout exactly: status=complete, count, assignment_sha256, semantic_request_sha256, response_sha256, producer_receipt_sha256. Join the observed write invocation/exit/safe result to that same actual agent/container. Freeze a write terminal receipt and page-delivery receipt. No actor-private tool-history inspection is part of this design.

The currently read `review-actor-prelaunch-joins-20261005-v1.json` matches A/B-00000 export assignment pins, but explicitly says container provenance pending, container ID null and delivery not granted. It is insufficient as final execution evidence. Driver proposal bytes are not actual runtime/model configuration.

## Exact expected metadata supplied by ROOT

Create one canonical compact UTF-8 JSON string (no trailing newline for the argument hash), after evidence capture, with exactly the script's `EXPECTED_FIELDS`:

`schema_version` integer1; `kind` privoke-review-actor-final-expectation-v1; `chunk`; `logical_actor_id`; `actual_agent_id`; `producer_id`; `ensemble_id`; `container_id` actual full64 hex; `container_hostname` actual Docker Config.Hostname; `image_id` exact sha256:2bf32e1dd5ba86d33f69654191953eb4487118cb0ee62a0226beaa43fdbffd47; `model` effective gpt-6-luna; `effort` effective medium; `count` assigned150 or96; `assignment_sha256`; `semantic_request_sha256`; `response_sha256`; `producer_receipt_sha256`; `execution_join_sha256`; `page_delivery_receipt_sha256`; `write_terminal_sha256`.

Logical IDs must match `root/review_a_00000` or equivalent frozen chunk; actual canonical task IDs must match `/root/review_a_00000`. Producer/ensemble are the original frozen values. ROOT must obtain effective model configuration from its actual launch evidence, not manufacture the required value. The script checks metadata consistency and echoes receipt hashes; ROOT independently verifies the genuine receipts and their substantive joins. No default, unknown or planned provenance is accepted as actual.

## ROOT invocation and same-container proof

After writer exit, revoke further actor tool operations and keep the retained actor container idle. Freeze expected metadata RAW hash and script RAW hash. Verify the current inspected container ID/image/mount/security matches the frozen genuine execution join. This narrowly scoped `docker exec` targets the exact full container ID to prevent resolving a service name to another actor; it changes no Compose lifecycle, mounts, environment or identity.

```powershell
# All variables below are ROOT's independently authenticated metadata, never request bodies.
$scriptPath = 'D:\Git Repositories\Privoke-Research-Project\evaluation\results\goal_audit_20261004\review-actor-final-audit-v1.py'
# $actorContainerId = exact64 inspected container ID
# $expectedJson = exact closed metadata string above, no newline
# $expectedJsonSha256 = independently frozen RAW SHA256 of that UTF-8 string
Get-Content -LiteralPath $scriptPath -Raw |
  docker exec -i $actorContainerId python -B - --expected-json $expectedJson --expected-json-sha256 $expectedJsonSha256
# Capture actual exit code, fixed hash-only stdout, and repeat identity/security inspect.
```

ROOT must use safe native argument passing for the JSON string (or the existing reviewed exact-container execution transport); do not interpolate it into a shell-built command. Actual CLI output count and four hashes must equal the independently audited output. Pin the final audit stdout/terminal and post-inspect metadata, then freeze the completed external join. Do not substitute a separate audit container or another response volume. No docker socket or inspection credentials enter the actor container.

## Private audit guarantees and limits

Audit authenticates `/chunk` exact3 members and `/response` exact3 members. It holds nofollow parent and original file descriptors until success, checks effective UID0/private directories0700/regular files0600/nlink1/bounds, streams each RAW hash, rechecks every file state and exact directory closure after all reads. Assignment joins logical actor/producer/ensemble/index/count; producer receipt joins actor/producer/assignment/response hashes. Hostname is a same-container cross-check against externally inspected Config.Hostname, not an intrinsic authentication of full container/image/model identity. The source image/model/agent claim is established only by ROOT's genuine external runtime evidence.

AST and13 synthetic cases passed: positive; wrong assignment/request/response/producer hashes; altered package bytes; wrong file/directory modes; extra output member; wrong logical actor; extra producer-receipt member; wrong hostname; response mutation during a later read. These used a fake POSIX filesystem/runtime, not actual private data or Docker. ROOT still owns actual Linux execution and evidence review. Audit status does not attest label truth, full-prompt understanding, independence or fitting authorization.
