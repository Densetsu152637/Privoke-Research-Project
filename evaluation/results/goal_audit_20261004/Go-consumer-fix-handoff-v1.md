# Go scratch consumer contract fix handoff v1

Objective: resolve scratch producer/consumer mismatch without changing legacy validation.

Branch codex/scratch-presence-contracts; stable commit 8cae1b436bd79cbb617786fad44d42b261664d85; parent b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5; worktree D:/Git Worktrees/cascade-runtime-docs/Privoke-Research-Project is clean. Source writes stopped.

Shared validateRequest now applies nonempty ASCII <=128 bytes for the exact six IDs returned by existing isScratchModelID. Existing generic identifier control checks still run first. Unary validates before catalog access; streaming delegates to that same unary path. Legacy optional Unicode <=256-byte consumer behavior is unchanged.

New TestScratchRequestConsumerContract covers all six IDs for empty/Unicode/newline/DEL/ASCII128/ASCII129, checks invalid unary calls with nil catalog to prove rejection precedes catalog access, and retains legacy empty/Unicode/ASCII129 acceptance. Unicode cases use explicit Go Unicode escapes.

Canonical LF SHA256:
- services/model-streaming-service/cmd/server/streaming_server.go: 5cb96e913665f707086bef81d0286468a08ade0051577b4c28300331dd74b161
- services/model-streaming-service/cmd/server/scratch_presence_test.go: 0219acbe29be92ee5500fe513ddbb34bab1bab41906c8bc210eb34c4f607625b

Checks: full two-file diff reviewed; git diff --check PASS; clean commit/status verified. Go and gofmt unavailable on host; compile/test/formatter checks UNRUN here. Root must run readonly Go formatting verification, Go race suite and independent focused v2 review before integration. Existing eight Python scratch tests were previously PASS and Python sources are unchanged; not repeated or recounted. No Docker, network, actual models/data, catalog or services touched. No protocol/protobuf/schema/cap changes. Token telemetry unavailable.
