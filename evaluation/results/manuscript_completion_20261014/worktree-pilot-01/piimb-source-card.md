---
license: cc-by-nc-4.0
configs:
  - config_name: full_text
    data_files:
      - split: test
        path: data/test.jsonl
  - config_name: sentences
    data_files:
      - split: test
        path: data/test_sentences.jsonl
    default: true
---

# 🎭 PIIMB: PII Masking Benchmark

PIIMB measures **zero-shot PII masking**: a model's ability to mask any PII out-of-the-box, without fine-tuning or label customization. 

We designed its evaluation to be character-based and label-agnostic (more details below).

This is an attempt to reflect the most common deployment scenarios where users need broad coverage across document and entity types with no downstream customization (e.g general privacy or data protection). 

For specialised use cases, this benchmark does not provide the full picture. You should supplement it with evals on custom datasets that better represent your target domain and entity types.


## Tasks

The benchmark is organised around tasks. Each task draws from a public source dataset. A single source dataset can back more than one task (e.g. AI4Privacy is sampled independently for an English-only and a multilingual task). Up to 5,000 documents are randomly sampled per task.

| Task | Source dataset | Source split | Documents | Sentences | PII entities | Languages |
|---|---|---|---|---|---|---|
| `ai4privacy-en` | [Ai4Privacy OpenPII 1M](https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1m) | `validation` | 5,000 | 18,538 | 38,425 | EN |
| `ai4privacy-multi` | [Ai4Privacy OpenPII 1M](https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1m) | `validation` | 4,991 | 16,413 | 35,502 | 23 (BG, CS, DA, DE, EL, EN, ES, ET, FI, FR, HR, HU, IT, LT, LV, NL, PL, PT, RO, SK, SL, SR, SV) |
| `nemotron-pii` | [NVIDIA Nemotron-PII](https://huggingface.co/datasets/nvidia/Nemotron-PII) | `test` | 5,000 | 77,907 | 42,624 | EN |
| `gretel` | [Gretel PII Masking EN v1](https://huggingface.co/datasets/gretelai/gretel-pii-masking-en-v1) | `test` | 5,000 | 19,601 | 21,378 | EN |
| `privy` | [Privy](https://huggingface.co/datasets/piimb/privy) | `test` | 5,000 | 5,363 | 9,288 | EN |
| `mapa-eur-lex` | [MAPA EUR-LEX PII](https://huggingface.co/datasets/piimb/mapa-eur-lex-pii) | `test` | 42 | 12,200 | 4,631 | 21 (BG, CS, DA, DE, EL, EN, ES, ET, FI, FR, GA, HU, IT, LT, LV, MT, NL, PT, RO, SK, SV) |

**Total:** ~25k documents, ~150k sentences, ~152k PII entities.

The `ai4privacy-en` and `ai4privacy-multi` tasks are sampled independently from the same source dataset. The multilingual task uses stratified sampling to ensure equal representation across languages.

As the test sets are publicly accessible, this benchmark operates on an **honor system**. Model trainers are expected to ensure their models have not been trained, fine-tuned, or otherwise overfit on the test data.

### MAPA EUR-LEX label remapping and filtering

The source [piimb/mapa-eur-lex-pii](https://huggingface.co/datasets/piimb/mapa-eur-lex-pii) dataset was fully relabeled from the original MAPA annotations; see that dataset card for the label taxonomy and relabeling rationale.

On top of that, this repo applies a couple of task-specific adjustments to improve PII model performance:

- **Drop out-of-scope labels** — `unique_id` and `amount` entities are removed, as they fall outside privacy masking.
- **Rename `title` → `honorific`** — the more specific label is less ambiguous than the generic `title`, which helps GLiNER-style models.

### Sentence splitting

Full documents are split into sentences using [SaT](https://github.com/segment-any-text/wtpsplit) (`sat-12l-sm` model).
Sentences that exceed 512 tokens are further split by SaT with `max_length=500`.
Entity boundaries are remapped to sentence-relative offsets; entities spanning a sentence boundary are clipped.

These form the default `sentences` dataset subset.

## Metrics

### Masking metrics (used for ranking)

Masking metrics operate at the **character level**, not the entity level.
Overlapping or consecutive PII spans are merged before evaluation to prevent double-counting.
Evaluation is **label-agnostic**: only the character positions matter, not the PII category.

- **Precision** — fraction of predicted characters that fall within a true PII span.
- **Recall** — fraction of true PII characters that are covered by a prediction.
- **F1** — harmonic mean of precision and recall.
- **F2** — weighted harmonic mean with β=2, giving recall twice the weight of precision.
- **FPR** — fraction of non-PII characters that are incorrectly predicted as PII. Note: some of the benchmark tasks have a higher PII density than typical real-world text. Because FPR denominates by non-PII characters, a smaller proportion of non-PII text amplifies the rate. Expect higher values than on natural documents with sparser PII.

> **The primary ranking metric is the masking F2 score**, because missing PII (low recall) is more costly than over-masking (low precision).

Scores are **micro-averaged** within each task — numerators and denominators are accumulated over all documents before computing the final ratios, so longer documents contribute proportionally more.

`Avg` score columns are then the **simple average** of per-task scores. The `Avg F2` column is used for the leaderboard ranking.

#### Why character-level masking metrics instead of standard NER metrics?

[SemEval 2013 Task 9.1 NER metrics](https://www.davidsbatista.net/blog/2018/05/09/Named_Entity_Evaluation/) have three properties that make them unsuitable as a primary ranking metric for zero-shot PII masking:

1. **Flat partial credit.** The partial-match scenario assigns a flat **0.5** to any overlapping prediction, whether it covers 99% of an entity or a single character. Character-level precision and recall scale proportionally with actual coverage.
2. **Tokenizer sensitivity.** Different tokenizers produce slightly different span boundaries. Strict/exact scenarios penalize these minor shifts as full misses, and partial collapses them all to the same 0.5. Character-level metrics are unaffected.
3. **Label granularity mismatch.** When a model uses finer-grained labels than the evaluation dataset (e.g. `first_name` / `middle_name` / `last_name` vs. a single `name`), multiple predictions span one ground-truth entity but only one counts as a match. Even in "exact" and "partial" scenarios, the rest are counted as "spurious" despite perfect coverage. Character-level metrics are unaffected.

### NER metrics (supplementary)

Entity-level metrics are computed with [nervaluate](https://github.com/MantisAI/nervaluate), covering strict, exact, partial, and type match scenarios.
These are provided as supplementary diagnostics and are **not used for ranking**.


## Model Inference

All models are run on the `sentences` dataset subset.

### Token Classification transformers

Models are run via the HuggingFace `transformers` token-classification pipeline with `aggregation_strategy="simple"`, which merges subword tokens back into words without confidence thresholding.
Token-level predictions are converted to character-level spans.
GPU, MPS, and CPU are auto-detected.

### GLiNER

GLiNER models are loaded with `gliner.GLiNER.from_pretrained()` and called via `model.inference(texts, labels, batch_size)`.
The model receives the list of PII label names from the current task and returns character-level entity spans directly.
Default `max_length` is 512 tokens; default confidence `threshold` is 0.3 in order to prioritize recall.

### GLiNER2

GLiNER2 models are loaded with `gliner2.GLiNER2.from_pretrained()` and called via `model.batch_extract_entities()`.
Like GLiNER, the model receives the list of PII label names and returns character-level entity spans.
Default confidence `threshold` is 0.3 to prioritise recall.

### Presidio

[Microsoft Presidio](https://github.com/microsoft/presidio) models use Presidio's `AnalyzerEngine` with a spaCy NLP backend.
Model IDs follow the format `presidio/<spacy_model>` (e.g. `presidio/en_core_web_lg`).
Inference runs through Presidio's `BatchAnalyzerEngine`.
Uses `threshold` = 0.0 to prioritise recall.

## Credits

This benchmark uses samples from the following datasets:

- **[Ai4Privacy OpenPII 1M](https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1m)** by [Ai4Privacy](https://www.ai4privacy.com/) (Ai Suisse SA), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- **[Gretel PII Masking EN v1](https://huggingface.co/datasets/gretelai/gretel-pii-masking-en-v1)** by [Gretel.ai](https://gretel.ai/), licensed under [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0).
- **[NVIDIA Nemotron-PII](https://huggingface.co/datasets/nvidia/Nemotron-PII)** by [NVIDIA](https://www.nvidia.com/), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- **[Privy](https://huggingface.co/datasets/beki/privy)** by [Benjamin Kilimnik](https://huggingface.co/beki), licensed under [MIT](https://choosealicense.com/licenses/mit/). Forked as [piimb/privy](https://huggingface.co/datasets/piimb/privy).
- **[MAPA EUR-LEX PII](https://huggingface.co/datasets/piimb/mapa-eur-lex-pii)** by [piimb](https://huggingface.co/piimb), derived from [dglover1/mapa-eur-lex](https://huggingface.co/datasets/dglover1/mapa-eur-lex) and the [MAPA project](https://mapa-project.eu/), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## License

This benchmark is licensed under [Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0)](https://creativecommons.org/licenses/by-nc/4.0/).

You are free to share and adapt the material for non-commercial purposes, with appropriate attribution. See the full license text for details.

## Coming Soon

**New Datasets**

I am on the lookout for other test splits of high-quality public dataset! This benchmark should be as diverse as possible to approximate real-world performance.

**Sentences vs Full Text**

piimb splits the texts with [SaT](https://github.com/segment-any-text/wtpsplit), then runs inference on each sentence.
This is good for models with small max_tokens, but might be a disadvantage for models with large max_tokens.
I plan to make for a fairer comparison by enabling models to run on either sentences or full text.

**Breakdown by Entity Type**

To prevent unfairly rewarding very generalist models, add the option to select only the type of entities (e.g personal, clinical, financial) to compare models against.
