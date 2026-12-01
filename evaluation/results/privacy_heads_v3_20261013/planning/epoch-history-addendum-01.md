# PH3-EPOCHS-ADDENDUM-01: recorded historical V3 window epochs

Status: ready for root review; root accepted the source finding and authorized this append-only correction. Date: 2026-10-13 Australia/Sydney. This supplements the earlier hashed `epoch-history.md` without modifying it.

The documentation review found that the historical V3 FULL seed42 evidence explicitly records an epoch count. Its value is **32 policy epochs/passes through the frozen512-occurrence TRAIN window** for each tier. These are full-model passes jointly updating encoder, pooler and heads; they are not a separate head-only stage or an upstream linguistic-pretraining count.

Primary evidence opened as JSON metadata only:

| Tier | Exact retained path | SHA256 |
| --- | --- | --- |
| Efficient | `models/experiments/pretrained_v3_20261012/final-models/efficient/training-evidence.json` | `8afc4775a48beb2250d9d20dac7a3e62d1f1b6afaf7b23d367ead4af1da0ba64` |
| Balanced | `models/experiments/pretrained_v3_20261012/final-models/balanced/training-evidence.json` | `f6092b627c69f065c3e87c0e8b6282443f114cda12b35e8c44b2b69b6de0d56d` |
| Quality | `models/experiments/pretrained_v3_20261012/final-models/quality/training-evidence.json` | `c7ccc19dd2d946191467919aeea81d01ab0e1808029f57a573d3e4181ac5462c` |

Every one of these three files has:

```text
policy.epochs = 32
policy.steps = 256
policy.window_batches = 8
policy.batch_rows = 64
counts.optimizer_steps = 256
counts.train_rows = 16384
source.train_rows = 512
scope = full_encoder
```

The number32 is read directly from `policy.epochs`, not inferred from exposures alone. The opened historical implementation (`extension/client-runtime/src/v3/training.py`) cycles through one of the eight64-row batches at `offset=(step % window_batches)*64`;256 recorded steps therefore cover32 complete passes through that frozen window. The16,384 row exposures include repeated presentations/transforms; neither512 occurrences nor16,384 exposures is an independent-case count.

Replace historical wording such as “epoch count not established here” with “32 recorded passes through the frozen512-occurrence window,256 full-model optimizer steps and16,384 repeated exposures; no separate head-only stage.” The older quality FULL42 artifact remains a raw guard-rejected candidate; these executed optimization counts do not establish publication/guard acceptance.

Keep the histories separate:

- Upstream Google BERT linguistic-pretraining epochs/steps remain unknown in inspected checkpoint-specific provenance; this addendum supplies no upstream count.
- Historical FULL42 passes jointly train encoder/pooler/heads on512 window occurrences and are not the current PH3 lineage.
- Current PH3 starts from independently pinned linguistic ORIGINALs, freezes encoder/pooler and trains only heads on6240 original TRAIN rows per epoch:32/30/30 completed epochs, selected12/7/4. These are different epoch units/workloads.

Verification command: host `evaluation/.venv-fuzzer-study/Scripts/python.exe -u` parsed the three explicit `final-models/<tier>/training-evidence.json` files and printed the listed policy/count/source fields and SHA256 hashes; exit0. No model weights, inference, fitting, external research, protected-final payload or source/Git edits were involved. Existing immutable ledger remains SHA256 `40643cb3e65a6d2eae7d9643cded24abd21d47d06e3a2f2c0e94e99b48cfd695`. Root/document author owns final paper/report correction and acceptance.
