# PH3-BALANCED-QUALITY-RUNTIME-01

Exact user prompt: “it is incredibly wierd that balanced is better performing than the quality model. Is there a difference in training and in runtime execution between these models?”

2026-10-13. Bounded runtime half; ready for root review. Primary checkout HEAD `912ff9d858b813eb21f99dcea81628b2f249a35f`. Read-only source/config/readiness inspection; no model loading, inference, retraining, tests, new evaluation, Git mutation or tracked writes. Training/base analysis belongs to the other assigned owner. Current PH3 checkpoints are distinct from historical FULL42.

**Finding:** balanced and quality use the same inference implementation and execution settings. The substantial runtime difference is encoder architecture/weights: quality executes twelve BERT blocks versus balanced's two, both at width256. There is no observed quality-only execution policy or wrong-package indication. Shared postprocessing can interact differently with their logits, but this inspection does not prove why one produces more correct answers.

## Current execution facts

| Property | Balanced | Quality | Evidence |
| --- | --- | --- | --- |
| Encoder | BERT2 layers, hidden256,4 attention heads, FFN1024 | BERT12 layers, hidden256,4 attention heads, FFN1024 | Actual selected `config.json`; shared tier pins `shared/python/privoke_model/v3_contract.py:17` |
| Total parameters | 9,596,180 | 17,493,780 | Actual selected manifests |
| Task readout | Three affine heads, six tensors;4/6/10 outputs;5,140 parameters | Identical shape/count | `extension/client-runtime/src/v3/model.py:39` and actual hidden-size configs |
| Inference lane | Host Windows CPU, Torch2.11.0+cpu, Python3.11.9,4 Torch threads | Same | Actual `comparison/servers/v3-<tier>/ready-attempt-01.json` environment/capabilities |
| Numeric/mode | All state tensors finite float32; eval mode, dropout disabled, `torch.no_grad()` | Same | `model.py:19`, `model.py:56`, `model.py:86` |
| Requests | Batch1, concurrency1, explicit semantic[4], empty hints, no presence gate | Same | Registry; adapter; `privacy_heads_v3_comparison.py:111` |
| Tokenization | Same uncased WordPiece vocabulary; shared normalization; special tokens;512-token cap; reject rather than truncate | Same | `model.py:52`, `model.py:74`; actual identical vocab SHA |
| Forward | Full BERT encoder → `pooler_output` → affine task logits | Same formula, deeper encoder | `model.py:82` |
| Measured RPC p50/p95 | 3.8355 /5.119 ms | 10.0945 /13.0244 ms | Accepted fresh analysis; quality p50 is2.632× balanced |

Both actual configs declare dropout probabilities0.1, but constructor `.eval()` disables those modules at inference; neither tier runs stochastic dropout. Both share GELU and512 positional capacity. The common vocabulary SHA256 is `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3`, so a different tokenizer vocabulary is not the explanation. No PH3 row exceeded the admitted native caps, as previously audited.

## Shared call path and output policy

`evaluation/privacy-heads-v3-server.py:8` sets common backend thread environment variables to4. `evaluation/privoke_eval/privacy_heads_v3_serving.py:20` validates the selected export/manifest, loads `PretrainedV3` on CPU and substitutes immutable loading into the same `RuntimeServer`. The adapter's `serve` function sets `V3_TORCH_THREADS` from the common protocol, uses one gRPC worker and registers inference only; training methods are disabled. There is a V1-versus-V3 family branch, no balanced-versus-quality inference branch.

`services/pretrained-v3/src/runtime_server.py:31` verifies the same dependency versions, enables deterministic Torch algorithms and sets4 threads. Both retained ready records report the identical versions/device/threads. `AnalyzePrompt` at line74 locks the model, uses the explicitly selected manifest, verifies model identity and calls `model.findings(request.text, identity)`; it does not route one tier to regex/NER, GPU, a presence gate or a different confidence policy.

`model.py:86` uses sensitivity/visibility softmax argmax and independent category sigmoid threshold **>=0.5**. Categories are not removed merely because sensitivity is S0: shared `privoke_contracts/classification.py:129` packs exactly the supplied categories. Confidence is the shared rounded maximum across sensitivity/category probabilities, clamped to0.999. `findings` omits only the exact clean `S0 + empty categories + PU` result; the response supplies the same clean classification and ALLOW. There is no tier-specific category suppression or hint override.

Actions use the same `extension/client-runtime/src/classification/classification_policy.py:39`: ordinary baseline S3 BLOCK/S2 WARN, with common identifier/visibility rules and confidence<0.5 moderation. This shared policy may convert differing model logits into different actions, but an action-only policy effect cannot by itself explain the category-F1 difference. Attribution would require controlled additional analysis/experiments, which were not run here.

The fixed serial evaluation sequence was V1 efficient/balanced/quality, then V3 efficient/balanced/quality. Each package got the same first four TRAIN warmups followed by the same fresh row order (`privacy_heads_v3_comparison.py:306`). Neither tier received fresh-data runtime fitting. Fixed order/uncontrolled host conditions limit causal latency comparisons; deeper computation is consistent with quality's slower timings, without establishing exact overhead attribution.

## Identity confidence and causal limits

`PretrainedV3.load` verifies manifest/blob/config/vocabulary hashes, every finite float32 tensor hash and the exact model key set (`model.py:59`). The retained registry and previous independent raw audit already established correct selected checkpoint/native identities, semantic execution and zero errors for both. No repeated9,360-row audit was needed. This source pass finds no evidence that quality ran with balanced weights, an unintended threshold, truncation or a different execution mode.

The label “quality” is a tier name, not a guarantee of superiority after fitting identical-size linear heads over different frozen representations. Different encoder representations and learned head values are established facts. Which representation is more linearly useful for this synthetic target, whether an optimizer setting favors one, and how calibration/policy interactions contribute remain hypotheses for the training analysis or a separately authorized controlled experiment. Current evidence does not establish a runtime bug or a causal explanation for the accuracy ranking.

## Source hashes

The frozen PH3 protocol remains SHA256 `230ec5a5f6f2330e3076523e0a8b30e682f76bc87f3d4a72ea2bdd4c36a833f6`; registry `d124ef10d1e37a08d126c17fd714e03ba4cc66e8a99bb864c7183ab99f3a9363`; accepted analysis `98edb4166bf97742d9c766456ffc14b5d8af20bf205f00486fa54584183699ce`. Exact replay uses retained working-tree source bytes, not Git HEAD alone.

| Source | SHA256 |
| --- | --- |
| `evaluation/privoke_eval/privacy_heads_v3_serving.py` | `39d9e3ee113fb936d1cd86c66cb6734ae9b82aee320315cba4aac1aac67ec948` |
| `evaluation/privacy-heads-v3-server.py` | `aaa0a2d025b2111317e5b5f807c034729a173460ac5b3db2a017dbafa748f5a2` |
| `extension/client-runtime/src/v3/model.py` | `04ecca59b444caf7bea1650c01f7f41e32ddb782c236154cfb77b4e4eb0a5904` |
| `services/pretrained-v3/src/runtime_server.py` | `4735892694309df0f34bcc828f8a602f86f7c466c412e2be6956d31ef099cfe8` |
| `shared/python/privoke_model/v3_contract.py` | `be1b90721b94bdea4c75884b26bd9e434cbfa40977668a328492c339491e899c` |
| `shared/python/privoke_contracts/classification.py` | `3c7d7131de0b637b54bba837917e633dbbe8e372ffa88b19652fe5b07a425481` |
| `extension/client-runtime/src/classification/classification_policy.py` | `349fbb9c252ecd2d5de57034d596434d07c9ad5322b39c3f3084f01a0e279bf4` |
| `evaluation/privoke_eval/privacy_heads_v3_comparison.py` | `12050274d6e5910f44c31eca48b2100aa8525bcbd0350524d5b7ee49bceb4283` |

Owners: previously loaded shared/leaf/critic/research/data-analysis/validation/coordination owners; debugging owner reloaded for this assignment. Missing guessed source paths were resolved through scoped filename discovery; no material input remains unavailable. Bounded runtime milestone complete; root owns integration with the separate training diagnosis.
