# Add/add conflict resolution evidence

- In-progress merge: HEAD 5c67bb8f72d2889c2e08c3a8a0fcb5fa613d2fc2; MERGE_HEAD 01de1c6762b3a489384c3592c758f33b64bfa02e (codex/dataset-expansion-sources).
- Only resolved path: paper/research/dataset-expansion-protocol.md. The incoming file is the older initial protocol: it lacks the later approved training_text_key treatment, narrowly reviewed Nemotron two-locale rule and pre-fit amendment, and updated restricted-artifact exposure wording. Current HEAD contains those later decisions and safeguards; they are retained.
- History check: git cherry HEAD MERGE_HEAD returned 3 patch-equivalent commits and 0 unmatched commits (all three incoming commits are patch-equivalent). File comparison showed the incoming wording is superseded by later approved changes; it adds no unmatched intent.
- Exact resolution proof: working-file Git blob 21ab7ab153689682c5edf70d7efd406f924fb51d equals stage 2 (HEAD) blob 21ab7ab153689682c5edf70d7efd406f924fb51d; raw file SHA-256 962198b384aaed7fd5fb98e10c778b295ac6403c0dd1ba5ea376c28ec786eafe; conflict markers remaining 0.
- No other path was edited. The file remains unmerged in the index (AA); it was not staged or committed. No tests, Docker, data access, or other Git mutation was performed.

This is an evidence-based preservation of the HEAD protocol, not a blind side choice: stage-3 differences are superseded initial rules, while the incoming commit patches are already equivalent to changes represented in current history. Root retains staging, tree inspection, tests, and merge ownership.
