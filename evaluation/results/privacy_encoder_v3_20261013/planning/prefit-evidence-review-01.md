# EN3-PREFIT-EVIDENCE-01 — actual all-tier probe reconciliation

2026-10-13 Australia/Sydney. **Actual probe/native evidence PASS for both prepared candidate lanes; ready for root review.** Final lane choice awaits the separately authorized matched warm resource pilot; no fit authorization is created by this review. Exact user objective: “can you now fine tune the encoders for each tier?” No inference/probe/fitting rerun, DEVELOPMENT payload, fitted checkpoint, source edit, Git mutation or new research was performed by this reviewer.

## Independent actual-tensor checks

[prefit-tensor-audit-01.py](prefit-tensor-audit-01.py), SHA256 `bf92393da588956b68cea533680e67365060a8aaadf8bd5e26f1f605443a4690`, ran with host `evaluation/.venv-v3-study/Scripts/python.exe`; exit0. It imports only stdlib/Torch/safetensors and performs CPU tensor/metadata reads, without model classes or inference. Retained [prefit-tensor-audit-01.json](prefit-tensor-audit-01.json), SHA256 `c07f58165e5e6d63332007611fcf72f5ba6c32f1a58fb5a544d2e8909bbb0b49`, binds both protocols, six actual manifests/blobs/records and raw CLI command hashes.

For each CPU/CUDA tier, actual initial and probe safetensors are finite float32, complete native keys/shapes, with exact independently recomputed per-tensor byte hashes and native parameter counts. Initial copies match all five accepted PH3 selected asset files exactly, including source origins. Probe manifests preserve native config/vocabulary/publisher ancestry and use PH3 selected parents/full_encoder scope. Actual changed tensors and group membership exactly match recorded evidence: embeddings, every encoder layer, pooler and all six head tensor groups changed. Here all77/45/205 tensors changed for efficient/balanced/quality respectively; this observed result is not a general requirement that every individual gradient/tensor always be nonzero.

Reviewed source `gradient_proof` requires every named trainable parameter to have a present finite gradient, with nonzero aggregate gradients in the declared groups. Actual passed records contain all expected groups; the independent tensor audit confirms corresponding real updates. Merely setting requires_grad is not the acceptance source. Probe sidecars are purpose-limited scratch assets, not legacy published candidates or fitted selected exports.

## Bindings and executed work

| Binding | CPU candidate | CUDA candidate |
| --- | --- | --- |
| Run | `runs/cpu-01` | `runs/cuda-01` |
| Protocol SHA256 | `16d7074212d898555cd7d90662f2484bb8b48db15a27170f9ac68cd65abf6355` | `a131861d8979df76bc16dc23c966231fbab376facdff0d2be8dbfb6d47b6e125` |
| Probe acceptance SHA256 | `af521c831f8a6cbe1802c40b303803ea001d28051b4299a3a6159fb53c1c49d0` | `b1d4ef24109e298e01f1f43937afec0e7e8b5f900d5466dbf90d929e568bcd7a` |
| Training environment | Torch2.12.0+cu130, actual CPU,4 threads | Torch2.12.0+cu130, actual CUDA13.0/RTX5080,4 threads |

Both protocols bind the same164-file source closure `49446bef90807d993bc5e05e20bd343dbc293d5b806c77fce8995db0b1535cf1`. Every live and retained source-byte hash was independently checked. Both bind admitted R3 manifest `9f443b0123c65caec2fbf9aa9ff213578841f28068e094e91593e3cc7de08da1`; TRAIN/validation actual hashes/counts, dataset proof and data source hashes reconcile. Fresh-evaluation metadata is committed, but its payload was not opened. Probe approvals bind the accepted source review and explicitly authorize neither fitting nor DEVELOPMENT access. Exact runnable lineage is source closure plus retained working-tree bytes, not Git HEAD alone; task source commit was reported as `aed6829`.

All six retained CLI commands exited0 and their stdout JSON exactly equals the corresponding durable probe record. Arguments/executable/device/environment/protocol/acceptance/manifest/hash/elapsed fields reconcile to `implementation/candidate-probe-01/probe-execution.json`. Each probe used64 TRAIN rows,32 validation rows and a separate16-row TRAIN8+validation8 parity sample. CPU is actual CPU despite its CUDA-enabled wheel. CUDA records have deterministic float32/no TF32 and `:4096:8` CUBLAS workspace.

| Tier | CPU probe seconds | CUDA probe seconds | CUDA peak allocated bytes | Changed tensors per lane |
| --- | ---: | ---: | ---: | ---: |
| Efficient | 0.237190 | 15.624137 | 162707456 | 77 |
| Balanced | 0.303568 | 15.533754 | 259908608 | 45 |
| Quality | 1.184729 | 15.962342 | 417461248 | 205 |

Every CUDA command's retained external preflight has at least1536MiB free; the quality check recorded2002MiB free and99% GPU utilization. Peak allocation is this process's Torch allocation, not total GPU occupancy/free-memory proof. These cold one-update probes include validation work and startup/device effects; they cannot establish full-training throughput or model-quality superiority. CPU and CUDA both passed the bounded feasibility check. No probe quality metric was used to choose a lane or recipe.

## Actual cross-version native proof

Opened the now-stable `implementation/probe-native-01/check.py`, SHA256 `d0cabb2833b481308d719b7c6a699c0ae7ea2c60945df33d8cb7a8a7d3f25260`, and `execution.json`, SHA256 `72d89e1a6f8af11c7d0227faf32525aa8ea241dc7e2e9fb1ecd64b13c6f5ce48`. Four recorded reference/native commands exit0. Both actual proof hashes match root's handoff:

- `cpu-01-proof.json`: `5275f139ee40e813b70b89efe623a89b65971a80fb7dba2aba67a5385efa8227`.
- `cuda-01-proof.json`: `3ed7bb160c266c6e0164698612263d3ae98b441adfff2d8421c211f5df143b4a`.

The helper executes unchanged native preflight under actual Torch2.11.0+cpu, loads each of the six new probe assets, verifies manifest parent/scope, hashes and fixed16 case identities against its Torch2.12 CPU reference, checks finite logits and exact packed/named/confidence/actions, then reloads again and demands exact same-version payload equality. All six proofs report0 maximum cross-version logit difference and exact discrete/action/confidence/reload agreement. Native capabilities report CPU/4threads and the fixed old dependency contract; native source closure `53c3f1e853dc1894d21d99eeaeef55ec85e44d24b4c9145e9e5a4931339da174` is kept distinct from the164-file EN3 closure.

This reviewer independently reconciled all six reference hashes/assets/sample counts/logit dimensions/finite values and proof/helper/command bindings to the already audited tensor files. Current native inference was not rerun by the reviewer; the executed helper and retained proof establish that part. The initial CUDA-versus2.12CPU device checks were within declared tolerances, with exact discrete/action results; cross-version2.12CPU-versus2.11CPU checks happened to be exact. This proves these scratch probe assets, not future fitted exports, which still require their own native proof.

## Acceptance limits and lane decision

No material data/identity/tensor/native proof discrepancy found. Both prepared candidates satisfy the actual bounded prefit evidence gates. No fit/DEVELOPMENT access is authorized until root selects the prepared lane and writes protocol-bound prefit acceptance binding all three chosen probe hashes. The authorized additional quality-only warm resource pilot is for timing/memory feasibility only; it must use scratch PH3-selected copies, unchanged recipe/source and no validation/DEVELOPMENT quality selection. Its stable result may refine the resource recommendation without reopening these six passing audits.

CPU is a proven feasible alternative without shared GPU occupancy dependence. CUDA is also bounded-feasible; cold≈15.6second probe times alone do not determine steady training speed. Await the matched warm updates before a resource-only recommendation. Retain both candidates and failed attempts; do not overwrite protocol/device on the chosen run. Actual selected/terminal encoder changes, full checkpoint/epoch/stopping reconciliation and final native2.11 reload remain postfit gates. All instructions/ownership remain as in the accepted source review; only ignored review evidence was written.
