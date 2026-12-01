# Scratch presence trainer numerical review v1

Conclusion: BLOCK on padding numerical equivalence. This is a synthetic mechanics review, not a fit, data-eligibility review, full wrapper/RPC validation, or deployment approval.

Reviewed frozen trainer commit b25d996f44f8e6852f34e00473fff08a0b4e3340, clean worktree D:/Git Worktrees/dataset-expansion/Privoke-Research-Project. Shared dependency b1ece5b5a8dfc69d30a464bf4def5f0b997c6aa5; NumPy runtime dependency 58282147430d48f0098f20ce16987fcb7b214825. The b25 constructor correction compares supplied tensors and any optional supplied commitment to the deterministic profile initializer; all-profile synthetic rejection tests pass. It resolves the earlier caller-attested initialization boundary finding.

Canonical LF SHA256 commitments:

- evaluation/privoke_eval/in_house_presence_training.py: 34bfad452166c15eabdc0344107435a905b7bba79650175ab42960032ebf7957
- evaluation/tests/test_in_house_presence_training.py: b757431ed6687eb3c6272234c87168580413c4d24e9e53ab18236cf847b2cdc1
- evaluation/Dockerfile.training: 1567121bf27707a559a3d4320463f7674ca790a524264d9456842a41bfce6d42

## Material finding

P1: in_house_presence_training.py:265 masks padded keys with finite -10000.0. Valid finite real attention logits can fall below this sentinel, so padded values receive attention mass. NumPyTransformerEncoder.encode_tokens removes padding by each row's real length. The same model/input can therefore change prediction with batch padding, violating the fixed single/batch/runtime parity contract.

Independent reproducer (after importing the actual trainer with the pinned shared/runtime dependencies; only synthetic in-memory tensors changed):

```python
_, trainer = create_paired_trainers('efficient')
with torch.no_grad():
    for value in trainer.parameters.values():
        value.zero_()
    trainer.parameters['token_embedding'][0, 0] = 1
    trainer.parameters['position_embedding'][1, 0] = -2
    trainer.parameters['attention.query.weight'][0, 0] = 200
    trainer.parameters['attention.key.weight'][0, 0] = -200
    trainer.parameters['attention.value.weight'][0, 0] = 1
    trainer.parameters['attention.output.weight'][0, 0] = 1
    trainer.parameters['head.presence.weight'][0, 0] = 1
single = trainer.logits(*trainer.tensor_batch(['']))
batched = trainer.logits(*trainer.tensor_batch(['', 'x']))
arrays = trainer.export_parameters()
reference = (trainer.numpy_encoder().encode('') @ arrays['head.presence.weight']
             + arrays['head.presence.bias'])[0]
```

Actual float32 results: single 4.795807838439941, batched first row 0.0, NumPy reference 4.795807838439941. Allowed absolute difference at this reference is 0.00009791615676879883 (2e-6 + 2e-5 * abs(reference)). All parameters and outputs are finite. The real CLS key score is approximately -11547, lower than the padding sentinel. This is a mechanics counterexample, not a claim that the proposed optimizer would reach these weights.

Smallest correction: mask padded keys with negative infinity. The validated first real CLS token guarantees at least one unmasked key. Add this stressed finite-parameter single/batch/NumPy parity regression, and retain ordinary all-profile gradient/parity checks. No runtime or legacy contextual inference changes are needed for this finding.

Separately, the existing offline contextual mechanics adapter evaluation/privoke_eval/in_house_transformer_training.py:127 also contains the same finite sentinel. That textual observation is outside this binary trainer acceptance; I have not independently exercised its contextual outputs. Legacy production contextual Torch paths are unchanged.

## Actual validation and limits

Host Python3.13, Torch2.12.0+cpu and NumPy2.4.1 were already installed. No dependency installation, Docker, network, actual dataset, artifact file, locked partition, or model catalog access occurred.

The new author suite ran at b25 with explicit PRIVOKE_SHARED_SOURCE_ROOT and PRIVOKE_RUNTIME_SOURCE_ROOT pointing to the pinned dependency worktrees:

`C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_presence_training.py -v`

Result: 10 PASS, 0 SKIP, 0 FAIL. Coverage includes all-profile initial/single/batched NumPy encoder parity, nonzero finite full-encoder gradients and selected finite differences, head-only freezing, independent optimizer state, populated-state/parameter rollback, strict bool targets, initialization provenance, and export validation. These tests do not contain the stressed padding counterexample.

Additional independent synthetic probes: bias100 against false label gives unclipped BCE loss100 and bias gradient1, confirming loss is not clipped inference sigmoid; in-memory JSON serialize/parse validates, preserves float32 parameter fingerprint and negative zero, and retains the checksum when recomputed over the payload excluding its checksum field. An initial exploratory checksum comparison incorrectly included the checksum field; the corrected comparison passed and no artifact defect is claimed.

CPU forward math inspection matches float32 QKV scaling, tanh GELU, layer normalization eps1e-5, half-first/half-real-mean pooling, Adam lr0.001/weight decay0.0001 and global norm cap1.0. The demonstrated masking defect prevents numerical CLEAR despite the passing normal-range tests.

Unrun mandatory central checks: pinned Torch2.10.0+cpu Docker suite; integrated full scratch wrapper/generated RPC tests; independent review of the author correction. Existing helper parity is not full wrapper parity. No fitted performance, corpus coverage, 90/90 attainment, or study permission is inferred. Token telemetry unavailable. Source writes remain stopped; root owns correction assignment and integration.
