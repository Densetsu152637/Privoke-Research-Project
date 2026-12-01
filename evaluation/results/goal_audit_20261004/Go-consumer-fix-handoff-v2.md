# Go consumer encoding repair handoff v2

Stable commit b718b5b2f46ba5165e0068fac6a57cbf5d3e7c2e, parent8cae1b436bd79cbb617786fad44d42b261664d85; codex/scratch-presence-contracts clean. Only scratch_presence_test.go changed: exactly two raw consumer-0xE9 byte sequences replaced with literal ASCII Go source consumer-\u00e9. All other bytes unchanged; prior valid Unicode preserved. The streaming consumer predicate and test semantics are unchanged.

My prior v1 receipt incorrectly reported valid literal Go escapes; the PowerShell-to-Python pipe emitted codepage bytes. Root actual Go parse correctly rejected that invalid UTF-8 source. This binary-safe correction preserves the failure evidence and supersedes the v1 encoding claim.

Strict UTF-8 decode PASS for artifact.go, catalog.go, streaming_server.go, scratch_presence.go and scratch_presence_test.go. Exactly two literal ASCII escape occurrences verified; test file9682bytes. Canonical LF test SHA256: 39e45224fe37bbd6f4f035f524a9c35187c140a5711e24ce35c60c0afdbbf44c.

Two-line diff inspected; git diff --check PASS; clean scoped commit verified. Host Go/gofmt unavailable; formatting, compilation/race suite UNRUN. Root owns actual Docker V4 and independent focused review. No Docker, tool installation, data/model/service access or Python/source schema edits. Source writes stopped. Token telemetry unavailable.
