# Scratch presence trainer numerical review v2

Verdict: CLEAR for resolution of v1 padding P1 and the scoped synthetic numerical mechanics. No actual fitting, study execution, data approval, full wrapper/RPC acceptance or performance claim follows.

Frozen trainer b4b6813ca652cf704eb826ec74ec5d75c6fef640, parent b25d996f44f8e6852f34e00473fff08a0b4e3340, clean dataset-expansion worktree verified. Shared dependency 8cae1b436bd79cbb617786fad44d42b261664d85 (Python unchanged from b1ece5b5); runtime bc2912c7682ecd7db0ad7f13ee48ffac31327887 (NumPy encoder unchanged from 582821). Read full two-file correction diff and added test. No source writes.

Canonical LF hashes:

- evaluation/privoke_eval/in_house_presence_training.py: d064486e832f341406b8a508124d3535f4bf6f25ed83e9c5e798a32024fa21dd
- evaluation/tests/test_in_house_presence_training.py: eebf684507e56a509183dfea15818146d304c2d4b1a3e5eac566d818024e879f

The only production correction is line265: masked padded key scores now use float("-inf"). Validation guarantees a real CLS key in every row, avoiding an all-masked softmax. Canonical deterministic initialization checks remain unchanged. The added regression exercises all three profiles and both H/F modes, finite stressed weights, single/padded-batch logits, actual NumPy reference, and every trainable parameter's finite single/batch gradients with fixed atol2e-6/rtol2e-5. It directly addresses the earlier counterexample rather than weakening tolerance.

Independent rerun of the exact v1 efficient counterexample, using zeroed synthetic owned tensors and nonzero entries documented in v1, returned single4.795807838439941, batched-first4.795807838439941, NumPy4.795807838439941; absolute difference0.0. The prior difference was4.795807838439941. Independent saturated BCE check remains loss100, bias gradient1 for logit100 against false target, confirming unclipped training loss. No source or actual model parameters were altered.

Actual host command with explicit pinned shared/runtime source directories:

`C:/Python313/python.exe -B -m unittest discover -s evaluation/tests -p test_in_house_presence_training.py -v`

Result: 11 PASS, 0 SKIP, 0 FAIL (3.755seconds). Real preinstalled Torch2.12.0+cpu/NumPy2.4.1/Python3.13. Existing all-profile normal-range forward/finite-difference checks, strict labels, H/F parameter scope, clip, independent Adam state, populated optimizer rollback, initializer rejection and float32 export tests remain passing. Diff whitespace check passed. A dependency revision inspection initially omitted git -C and received ownership errors; rerun with explicit checkout paths verified exact revisions, without global Git changes.

Limits: host framework is not the pinned Torch2.10.0+cpu container. Root must run its strict Docker suite and integrated generated-wire/full wrapper checks. NumPy encoder/helper parity is not itself full wrapper probability/threshold/RPC validation. No datasets, artifact files, protected partitions, networks, Docker or services were used. The existing offline contextual adapter's finite sentinel noted in v1 remains a separate unexercised observation, not covered by this binary correction. Token telemetry unavailable. Writes stopped at this immutable receipt.
