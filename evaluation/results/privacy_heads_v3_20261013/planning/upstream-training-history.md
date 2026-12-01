# Upstream pretraining-count provenance

Checked 2026-10-13 for the user-requested base/encoder epoch and step counts. Scope: only the exact original model pins retained under `models/experiments/pretrained_v3_20261012/initials/<tier>/manifest.json`, their already-cited Google-published BERT Miniatures model-card family, and the paper directly cited by those cards. No model files were downloaded; no fitting, inference, or evaluation was run.

## Result

| Tier | Pinned publisher repository and revision | Upstream base/encoder pretraining epochs | Upstream optimizer steps | Result |
|---|---|---:|---:|---|
| efficient | `google/bert_uncased_L-4_H-128_A-2` @ `c29bee83fc7f003ac8c5e6e135529da4ecddb7c3`; manifest SHA-256 `a60ab3c01592dd3d759950f35fad1a291aa94e57c954cf6beffa4e97d66a686e` | Unknown | Unknown | The model card says it belongs to the 24 BERT Miniatures referenced by Turc et al. and uses the standard BERT recipe; it does not state this checkpoint's pretraining epoch or step count. The exact pinned README URL is recorded in `paper/ref.bib` as `googleBertL4H128A2`. |
| balanced | `google/bert_uncased_L-2_H-256_A-4` @ `4e937a8675e5afd9a4836735c186ec01695bc3ea`; manifest SHA-256 `81b3d20e1c695b81a159ec23b3b06567e548a84909f5de21fe8936966ec13fff` | Unknown | Unknown | Same shared BERT Miniatures card/paper lineage; no checkpoint-specific pretraining count found. Exact pinned README URL is recorded as `googleBertL2H256A4`. |
| quality | `google/bert_uncased_L-12_H-256_A-4` @ `2ab9a0f41435a4d23d4cbc11cc3e7c922545f13d`; manifest SHA-256 `c86f710946090e31cb9b15d2e2fc476fb23ac74286cbae59e4d5aa286c90210e` | Unknown | Unknown | Same shared BERT Miniatures card/paper lineage; no checkpoint-specific pretraining count found. Exact pinned README URL is recorded as `googleBertL12H256A4`. |

The base model's pretrained weights are present as pinned original source artifacts, so these values are not zero; the number of upstream updates is simply undocumented in the inspected checkpoint lineage. The current heads-only study adds zero encoder/pooler updates, as recorded in `epoch-history.md`; this does not make the upstream count zero.

## Source check and boundary

- Google-published model-card family: [pinned efficient card](https://huggingface.co/google/bert_uncased_L-4_H-128_A-2/blob/c29bee83fc7f003ac8c5e6e135529da4ecddb7c3/README.md), [pinned balanced card](https://huggingface.co/google/bert_uncased_L-2_H-256_A-4/blob/4e937a8675e5afd9a4836735c186ec01695bc3ea/README.md), [pinned quality card](https://huggingface.co/google/bert_uncased_L-12_H-256_A-4/blob/2ab9a0f41435a4d23d4cbc11cc3e7c922545f13d/README.md). Repository `paper/ref.bib` already contains the corresponding three BibTeX keys and pins (no BibTeX/source write made). The retrieved Google model-card text describes the family and points to the paper. Its 4-epoch statement is explicitly about per-task GLUE fine-tuning, not language-model pretraining: “For each task, we selected the best fine-tuning hyperparameters ... and trained for 4 epochs.” Do not report four as upstream base-model epochs.
- Direct browser `open` of the exact pinned README URLs was inaccessible during this check. The publisher's current Google model-card page was discoverable and showed this same family description; exact pinned revision identifiers and lineage were verified locally from the manifests and existing BibTeX. This limits version-specific statement verification, but cannot establish a missing count.
- Primary paper: Turc, Chang, Lee, and Toutanova, arXiv:1908.08962v2 (25 Sep 2019), [official arXiv PDF](https://arxiv.org/pdf/1908.08962). It explains MLM+ pretraining, identifies BookCorpus and English Wikipedia for its analysis, and says the analysis follows Devlin et al.'s pretraining procedure (PDF pp. 5–6, lines 261–275 and 461–465). It does not list “epochs” or “steps” anywhere in the PDF text; targeted searches for those terms and a full paper text inspection found no numeric pretraining duration. Crucially, that paper describes its experiments and the miniature-model family, but does not bind a particular training duration to each exact checkpoint SHA/revision. Thus its recipe and corpus details cannot be promoted to checkpoint-specific epoch/step counts.
- The model-card 4-epoch fine-tuning hyperparameter sweep is downstream task fine-tuning evidence only. Neither that figure nor any steps/corpus scale from a general BERT recipe is converted into a pretraining count here.

## Bibliography handling

No new BibTeX entry is required for the three model cards: `googleBertL4H128A2`, `googleBertL2H256A4`, and `googleBertL12H256A4` already exist in `paper/ref.bib`. The paper cited by those cards has no matching entry in that file. If the project later needs to cite the paper, a suitable proposed entry (not added by this task) is:

```bibtex
@misc{turc2019WellReadStudents,
  title = {Well-Read Students Learn Better: On the Importance of Pre-training Compact Models},
  author = {Turc, Iulia and Chang, Ming-Wei and Lee, Kenton and Toutanova, Kristina},
  year = {2019},
  eprint = {1908.08962},
  archivePrefix = {arXiv},
  primaryClass = {cs.CL},
  url = {https://arxiv.org/abs/1908.08962}
}
```
