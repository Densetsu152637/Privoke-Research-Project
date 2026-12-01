# In-house binary architecture addendum v1

This addendum fixes the remaining numerical and stream-validation details of the bounded additive implementation design. The source contract comprises the unchanged [proposal](in-house-binary-architecture-design-v1.md), raw SHA-256 `26f0cb8018c1fcc532f06e7a4d812194999f49cd74e66506f4e13d9779e64656`, plus this separately committed addendum. The independent [review](in-house-binary-architecture-review-v1.md), raw SHA-256 `d9e712a9420fad3dc2f77c0caa0b8b855ebee3fc6364f4741b6b4e52b65d61f9`, remains unchanged. These commitments identify design documents, not measured model results.

## Numerical comparison and exact outcomes

After float32 export, Torch-versus-NumPy comparisons of intermediate numerical tensors, scalar logits and probabilities use the fixed elementwise rule `abs(actual - reference) <= 2e-6 + 2e-5 * abs(reference)`. Both operands must be finite, with exact expected shapes; NaN or infinity cannot pass a tolerance check. The independent acceptance suite covers each of the three actual profile configurations, batches, Unicode text and padding, including the real first token with ID zero and masked padding. The tolerances are frozen before those checks. Any failure halts contract acceptance and fitting; outcomes cannot justify relaxing the bounds.

This numerical tolerance does not apply to exported float32 parameter bytes, checksum, framed fingerprint, requested or returned model identity, effective decision threshold, threshold label, policy action, or required detector/projection parity. Those checks remain exact. Threshold-neighborhood tests must derive the expected label from the actual runtime probability using `probability >= effective_request_threshold`, retaining the effective request threshold as float64. They must exercise neighboring values around that probability and endpoint thresholds, including zero. A close Torch probability cannot substitute for the runtime probability or excuse a different label or action.

## Closed metadata schema

The proposal's closed metadata fields and allowed values remain ASCII. Unicode metadata is a rejection test vector, including Unicode in an unexpected key or a value that fails its prescribed literal, hexadecimal or canonical decimal form. No metadata field, allowed value, wire schema or decoder behavior is widened to accommodate a fixture. Unicode input text remains part of numerical/normalization testing. Valid finite float32 values, including signed zero where allowed by the existing tensor contract, remain separate checksum/fingerprint test vectors.

## Stream guard ordering

The scratch stream guard is anchored to the explicit requested scratch model ID as well as the first and final architecture declarations. A requested scratch ID cannot escape the guard through missing metadata, an initial legacy architecture, later discriminator replacement, or a final legacy declaration. Conversely, a scratch architecture under a nonmatching requested ID must be rejected. The six requested IDs and their architecture/configuration/mode bindings remain exactly those in the proposal.

Before parameter accumulation, a scratch stream must have complete first-chunk metadata with the expected scratch architecture and identity/configuration declarations. Validate that first metadata and its bounded size before allocating from any advertised shape or value count. Reject every later nonempty metadata map before merging it or evaluating a changed discriminator. Do not merge first and validate the resulting map afterward.

Enforce the proposal's exact tensor inventory/shapes and profile counts, total value cap, configuration/artifact byte caps, and applicable transport/chunk bounds before allocation or concatenation can grow without limit. Check shape products and cumulative tensor/value/byte totals with bounded arithmetic; reject a limit violation before appending the offending chunk. Completion must recheck exact totals, architecture, identity, configuration and fingerprint. These ordering requirements add no wire field, updater allowance, online training route or model ID.

## Acceptance scope

The manager accepts this bounded implementation contract subject to independent source review and the required numerical, exact identity, rejection and lifecycle checks. Those checks are pending, not passed by this document. Real data preparation, fitting, scoring, catalog installation and deployment remain gated separately. Existing contextual and sparse behavior, defaults and frozen experiment choices are unchanged. No performance, privacy, human-label validation or IEEE-readiness claim follows from this addendum.

Checks for this addendum: both prior raw document hashes matched before writing; their bytes were not edited. Only this fresh ignored Markdown file was created. Runtime numerical tests and source implementation were not performed. Token telemetry is unavailable.
