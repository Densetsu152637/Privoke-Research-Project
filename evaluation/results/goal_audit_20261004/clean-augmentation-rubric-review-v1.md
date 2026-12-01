# Independent prospective rubric review: original revision

Verdict: BLOCK on two material wording conflicts in revision `e3681fa18e19dbae13c08481474e9d0ff2a0312d`. This receipt preserves the original review; the subsequent correction has a separate v2 receipt.

Reviewer: `/root/presence_critic`, independent reviewer reporting to `/root`; configured gpt-6.1-sol Specialist/high, balanced ceiling. No candidate rows, private predictions, Docker, RPC, model or final examples were accessed. Token telemetry is unavailable to this child.

## Immutable source binding

Worktree: `D:/Git Worktrees/contextual-cascade-results/Privoke-Research-Project`. The original source was reviewed before edits and rechecked through immutable Git blobs after the manager authorized correction edits. This receipt does not misattribute the subsequently changed working files to the original revision.

| Original LF Git blob | SHA-256 |
| --- | --- |
| `paper/research/clean-augmentation-rubric.json` | `fea460bae1b1ef2dcb119d1b8479f526e3e30fde422330ae930ff3fc7be7fcec` |
| `paper/research/clean-augmentation-labeling.md` | `cc072c2e52a6797ba7e37fd9d52dac3e171f34740466d850bd01b686a684ea7b` |

The referenced protocol canonical LF SHA-256 is `3991777aedadc8d50b7395a9ce8ef2aebfec946603229b823f1b6c118a16cbdf`; root raw CRLF SHA-256 is `881a227543eada8d88b7db007c52657a1b5589092e31959916785b6a883ff07b`. Both bindings were checked. The ten category enums exactly match `shared/python/privoke_contracts/classification.py`; the five unique native mappings agree with the pinned source-card identifier types.

## Material findings

1. **P1: unknown requests can become false content-presence labels.** JSON `categories[*].present_when`, lines 37–85, repeatedly says requests count, whereas `annotation_unit.scope`, `multi_label_rule` and the labeling guide define already-contained concrete content. The invented examples “What is my salary?” and “What is this patient's diagnosis?” do not supply an amount or diagnosis. A supplied name elsewhere could establish IDENTITY, but cannot establish the requested unknown HEALTH or FINANCIAL fact. Impact: a nominal clean-data experiment can train and evaluate against anticipatory request intent rather than its declared content-presence target. Smallest correction: require the complete prompt itself to state, quote or include the covered fact or supplied identifier; an unspecified request alone supplies none. Retain fictional, public and hypothetical concrete supplied content and genuine uncertainty.

2. **P2: the blanket model-label prohibition contradicts authorized provisional assistant annotation.** JSON `review_process.blinding`, lines 172–176, forbids model-generated labels while the same document permits provisional agent labels and the manager/user permits independent assistant annotation. Impact: the allowed annotation workflow is ambiguous and could be incorrectly treated as forbidden, or the anti-pseudo-label rule could be inconsistently applied. Smallest correction: explicitly allow an independent provisional assistant blinded to evaluated/trained detector outputs, fitting, thresholds, vocabularies and partition roles; forbid those detector outputs and pseudo-labels as annotation evidence.

Confidence: high for both findings, based on the original machine-readable contract and explanatory guide. These are prospective annotation-contract defects, not measured dataset-label failures.

## Cleared scope and limits

Whole-prompt review is required for native negatives; native labels and spans are preserved separately. Exact original-text Unicode code-point offsets remain separate from normalization used for grouping/exclusion. Source-positive malformed/unmatched/unresolved annotations cannot be silently converted to clean negatives. Provisional labels require provenance and later Professor confirmation. The rubric supplies neither privacy/sensitivity/visibility/action truth nor human agreement or deployment certification. Source eligibility, quotas, preparation implementation and actual annotations remain unvalidated. No runtime tests or new data experiments were needed for this prose/JSON review.
