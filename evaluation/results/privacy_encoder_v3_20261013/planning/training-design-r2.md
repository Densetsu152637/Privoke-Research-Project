# Accepted prospective amendments (EN3-R2)

Root decisions supersede R1 where inconsistent: epoch0 baseline is REFERENCE only, best trained epoch>=1 is selected without comparison to baseline. Report regressions; no automatic promotion. Scheduler update1=1/98, update98=1, update2940=0, persist exact next update. Full float32 deterministic, no AMP/TF32. CPU reference versus CPU reload requires exact logits/discrete/confidence/actions; CUDA versus CPU additionally uses atol1e-5/rtol1e-4, exact classification/actions and numeric confidence tolerance. Accumulation arithmetic equivalence test disables dropout only for that test; actual fitting enables encoder dropout0.1. Cross-environment old CPU server reload must be tested on actual new assets before serving acceptance. Fit requires source/data/base protocol, tests, real TRAIN/validation-only all-tier probe and root prefit GO. No DEVELOPMENT access before all exports fixed.

# Full-encoder privacy fine-tuning design (PE3-DESIGN-R1)

Exact user objective: “can you now fine tune the encoders for each tier?”

Design inspected at HEAD912ff9d858b813eb21f99dcea81628b2f249a35f. Status: proposed, awaiting root/critic acceptance and implementation; no fit or capability claim. Root integrates/cleans; no child delegation. Read-only sources, new ignored design only. Architecture workflow plus already loaded critic profile applies: no architect/analyst profile exists in the authoritative profiles directory; use available critic review role without inventing a profile. Shared/leaf/research/data-analysis/architecture/validation/coordination/coding/Git owners loaded.

## Source and lineage

Start each tier from its current PH3 SELECTED export, including its fitted heads, not linguistic ORIGINAL, terminal PH3 or historical FULL42. Pin selected manifest/blob/config/vocab and every tensor; preserve source assets read-only. Copy exact admitted initial assets to models/experiments/privacy_encoder_v3_20261013/initials/<tier>. Retain original linguistic ancestry and PH3 selected-stage metadata (12/7/4 head epochs); new encoder/head epochs are a distinct stage, never sum unlike epochs into a pretraining count.

Reuse R3 TRAIN6240/validation1560, strictly named+packed labels/hash/lineage validation before loader. Old fresh1560 is now opened: it may only be reported as reused DEVELOPMENT before/after, after all three selected/terminal exports freeze; no fresh/unseen/independent-test or selection claim. No new dataset needed for the user's requested encoder fine-tuning. Do not read reused DEVELOPMENT in prepare/probe/fit/selection.

## Fixed proposed recipe

Train every learned encoder, pooler and head tensor together with autograd through native model.forward(texts); no cached/detached pooled features. Verify optimizer membership exactly equals all named parameters once, with no duplicates/missing tensors. Same recipe for every tier, same seed42+epoch row permutations, same labels/weights and native tokenizer/pooling. CPU or independently proven CUDA is protocol-pinned; do not assume GPU support from hardware visibility.

- Full float32; no AMP, TF32 or quantization. Deterministic algorithms, fixed host thread count; CUDA requires supported deterministic configuration/CUBLAS workspace and all-device RNG capture. Device/env/source closure pinned before fit. Tiers run serially to bound resource ownership.
- Microbatch16, accumulate4 to effective64; 390 microbatches/epoch, 98 optimizer updates (last accumulation32rows). Normalize each effective-batch CE by global selected target-weight sum across its microbatches, BCE by actual effective rows*10. Do not average four already-normalized CE values: that changes the accepted objective. Gradient clip1 after accumulation, once/update; optimizer/scheduler advance once/update.
- AdamW encoder+pooler LR2e-5; heads LR1e-4, betas0.9/0.999, eps1e-8. Weight decay0.01 for matrix weights, zero for biases/LayerNorm; explicit named groups. Lower encoder LR limits disruption to pretrained weights while allowing heads to follow adapting features; this is a conservative fixed design choice, not empirically optimal tuning.
- Linear warmup98 updates (one epoch), then linear decay to zero at planned2940updates (30epochs), never recompute schedule based on early-stop outcome. Preserve scheduler step/state. Warmup scales both groups equally.
- model.train() during gradient work enables existing configured0.1 encoder/attention dropout; model.eval() for validation/export/RPC. Unlike PH3 cached heads-only fitting, this intentionally regularizes full-model updates. Check training mode immediately before forward, restore after validation; tokenization/normalization and BERT dense+tanh first-token pooler unchanged.
- Same TRAIN-derived class and category weights and three-task objective as PH3. Validation computed globally over all1560rows with exact CE numerator/denominator and BCE rows*10, not a mean of batch means. Retain weighted/unweighted per-head loss, categories TP/FP/FN, severity/visibility/packed/category-bearing metrics.
- Minimum5/maximum30epochs, patience5, strict total weighted validation-loss improvement >0.0001; keep earliest within delta, selected baseline checkpoint epoch0 also eligible. Minimum5 concerns executed training, not forced selection. This safeguards against degrading the good starting heads while still executing encoder adaptation. Log selected0 explicitly if no validation improvement; do not claim a selected artifact fine-tuned if its arrays remain initial. Independent root decision needed before declaring user goal fulfilled if any tier selects0.

The budget is materially different from frozen-feature head fitting: actual end-to-end encoder work, measured duration, no padded waiting. Maximum2940updates/187200rowexposures per tier. Hardware probe later may choose a prospectively amended shared microbatch/accumulation only if needed; change frozen protocol before real fit, preserve failed probe. No tier-specific validation or DEVELOPMENT tuning.

## New implementation map and contracts

New evaluation/privoke_eval/privacy_encoder_v3.py and evaluation/run-privacy-encoder-v3.py: prepare -> resource-probe (TRAIN/VAL only, after GO) -> fit/resume per tier -> export -> audit-training -> optional reused-development comparison. New evaluation/tests/test_privacy_encoder_v3.py and docs/privacy-encoder-training-v3.md. Reuse maintained native model loader, strict dataset parser/action/classification helpers, atomic content-addressed checkpoint utilities and semantic serving/comparison contracts by importing existing helpers where their hash-pinned contract is appropriate. Do not edit PH3 source159, protocols or result evidence. Keep new source closure separate and include all transitive maintained dependencies/live dirty source bytes. No PH3 load_initial() because it demands zero ORIGINAL heads; new loader accepts exact pinned selected nonzero heads and verifies lineage.

No need change native runtime/model schema: validate_manifest already admits scope full_encoder, immutable architecture/config/vocab and complete finite float32 inventory. New manifests use parent=PH3 selected manifest, original=linguistic ORIGINAL, scope=full_encoder, own evidence hash. Existing pretrained source pins remain ancestry, not a claim that fine-tuned weights equal publisher weights. New export index separates selected/terminal and binds full inventories; current heads-only export audit expecting frozen encoder is inapplicable and must not be reused unchanged. Record at least changed encoder, pooler and head groups and finite actual arrays; per-step nonzero finite gradient evidence is necessary, not merely requires_grad flags. Exempt only genuinely zero individual gradients with documented batch coverage; verify representative embeddings/each layer/pooler/each head receive gradients over a bounded real TRAIN sequence.

Persist full model, Adam moments, scheduler, Python/NumPy/CPU/CUDA RNG, accumulated global optimizer count, exposure count, selected model bytes/epoch/loss, patience and exact dataset/policy/env/source identity. Epoch-boundary atomic checkpoint: immutable content-addressed payload then atomic latest pointer; retain epoch evidence in payload so crash between pointer and JSON can reconcile on resume. Refuse changed identity, missing/corrupt pointer, concurrent lock or completed fit overwrite. Resume exact next epoch; incomplete epoch replays from last durable epoch using restored RNG, never silently skips remaining work. Full mid-epoch resume is unnecessary. Preserve failed attempts, logs, all chosen/terminal optimizer state and checkpoints; no deletion to hide failures.

Export each selected/terminal full-state model to native safetensors, strict reload actual values/logits/named+packed/confidence/actions on TRAIN/VAL only (avoid Classification object identity bug). CPU serving parity uses appropriate finite-logit tolerance if training on CUDA, with exact discrete outputs on fixed admission samples; do not promise bitwise CUDA/CPU logits. Hash/verify all serialized arrays exactly against checkpoint. Freeze all six exports before comparison tooling accesses reused DEVELOPMENT. Existing semantic-only explicit[4], actual[4], identity, empty hints and errors-as-incorrect checks remain mandatory.

## Focused acceptance tests and gates

1. Strict pin/label/hash rejection and optimizer exact named coverage; tiny native-compatible full model forward/backward changes encoder+pooler+all heads, not detached features. Accumulated weighted gradients agree with effective-batch reference, including final partial batch.
2. Dropout train/eval transitions; warmup/decay and final scheduler count; exact selection0/tie/patience boundary behavior. Validation aggregates across uneven batches equal global reference.
3. Interrupted epoch-boundary save/resume matches uninterrupted model/optimizer/scheduler/RNG trajectory in deterministic supported environment; corruption/identity/source drift rejected; pointer-write failure leaves prior durable checkpoint usable.
4. Selected and terminal export/load inventories match their actual checkpoints, encoder changes established, no missing tensor/unsupported native manifest, finite logits and value-based prediction/action parity; serialization failures retained.
5. Root/critic prefit accepts actual small TRAIN/VAL-only resource+gradient probe, environment and source closure. All real three fits and per-tier audits complete before any reused-development scoring. Report selected versus terminal work, initial PH3 head history, actual new encoder/pooler/head epochs and upstream unknown counts; training success distinct from improved reused scores.

## Rejected alternatives / limits

Cached pooled-feature optimization cannot fine-tune encoders. Restarting ORIGINAL discards user-requested continuation from the newly fitted heads. Old FULL42 frozen512window recipe is inadequate and not reused. Per-tier tuning or selection on now-open old fresh set would contaminate the comparison. A single fixed recipe may not be optimal for all architectures; no causal superiority, new fresh generalization or production promotion claim.

## Exact inherited pins

{
  "dataset_manifest_sha256": "9f443b0123c65caec2fbf9aa9ff213578841f28068e094e91593e3cc7de08da1",
  "dataset_files": {
    "fresh_eval": {
      "groups": 35,
      "path": "fresh-eval.jsonl",
      "rows": 1560,
      "sha256": "cbc52730b8ac7abb8f7274a08b00cf0ed9b7990645bfbd9d31e7f817daed8d39"
    },
    "train": {
      "groups": 140,
      "path": "train.jsonl",
      "rows": 6240,
      "sha256": "374de9e0929a098ecef160ebaec03df1de57df2269c00ffdd493eb946a3c98ec"
    },
    "validation": {
      "groups": 35,
      "path": "validation.jsonl",
      "rows": 1560,
      "sha256": "7301d57c70ff1d1d57ca2a3bdaa383933f670c92297127835dca247d24120745"
    }
  },
  "PH3_selected_manifests": {
    "efficient": "630a319ef482a1cc82e7c1122fe36d8e13503d681cbfc402838deedc09a4070c",
    "balanced": "5dfea2eb4ace6f3bc29ffed08e23bd138e7c7fce74a05d27d022260f4525c2d0",
    "quality": "dc656b2fca3e5debd541645842c8ddd4591bf7bb97a9abf84b7d36294b61e177"
  },
  "PH3_protocol_sha256": "230ec5a5f6f2330e3076523e0a8b30e682f76bc87f3d4a72ea2bdd4c36a833f6",
  "source_reads": {
    "evaluation/privoke_eval/privacy_heads_v3.py": "a87ab2896335531ff6d68b286b5e756c89cab0b172f2e0cfb5f02f62dcee4842",
    "extension/client-runtime/src/v3/model.py": "04ecca59b444caf7bea1650c01f7f41e32ddb782c236154cfb77b4e4eb0a5904",
    "shared/python/privoke_model/v3_contract.py": "be1b90721b94bdea4c75884b26bd9e434cbfa40977668a328492c339491e899c"
  }
}

## Accepted comparison continuation

EN3 admission and native CPU wrapper are separate from PH3 frozen-head validators. After all three selected/terminal/audit seals and actual oldCPU2.11 reload proofs, score only the three EN3 AFTER packages. Import immutable PH3 BEFORE raw controls pinned by analysis/registry/raw-inventory and parent manifests. Pair exact one-to-one case IDs, wire text, truth and allowed-action semantics, not cross-study request IDs. Errors remain incorrect; paired comparable/error denominators retained. New phase is reused DEVELOPMENT, with no fresh independence or cross-run latency speedup claim. All wrapper sources belong in the new protocol closure before prepare.
