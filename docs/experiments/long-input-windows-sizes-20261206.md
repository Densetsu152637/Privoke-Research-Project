# V3 long-input window sizes, 6 Dec 2026

> **Note on this branch.** The policy on this branch is the WARN contract of `5f141c3` (pull request 7): an input above
> 512 WordPiece tokens is not inspected by the semantic layer and gets WARN "inspection unavailable". The windows
> described below are experiment-only and exist only on `feat/long-input-windows`; this branch has no window code.

Follow-up to the record long-input-fix-20261202 (`docs/experiments/long-input-fix-20261202.md` on branch
`feat/long-input-windows`, not on this branch). Question:
do shorter V3 sliding windows fix the long-input weakness without the silent-evasion regression of the 510-token
windows? Aggregates only; no prompt text. At the time of the study, the product default (510-token windows) and the extension failure policy
were unchanged; both are superseded on this branch by the WARN contract of `5f141c3` (see the note above).

## Change

`extension/client-runtime/src/v3/model.py`: the window size, overlap and cap form a `WindowGeometry` (default
510/128/64, `DEFAULT_WINDOW_GEOMETRY`). `set_window_geometry` is an experiment and test override; nothing in the
runtime calls it. Inputs of at most 512 tokens always take the single-window path, whatever the geometry.
`WindowGeometry.for_budget` scales the cap so the windows still cover at least 24,576 content tokens.

| Label | Window content tokens | Overlap | Stride | `MAX_WINDOWS` | Token budget |
| --- | --- | --- | --- | --- | --- |
| w510 (default) | 510 | 128 | 382 | 64 | 24,576 |
| w254 | 254 | 64 | 190 | 130 | 24,764 |
| w126 | 126 | 32 | 94 | 262 | 24,660 |

Overlap is a quarter of the window. Windows per encoder call scale with the window (8 at 510, 16 at 254, 32 at
126), so each call carries about the same number of tokens.

## Method

Host Python, `evaluation/.venv-v1-v3-pipeline`, OMP/MKL 6 threads, CPU hardware lock held. Script
`evaluation/long_input_fix.py` (labels `w510`, `w254`, `w126`, `--plan control`, subcommand `sizes`); outputs in the
Git-ignored `evaluation/results/s13b/long-input-windows-20261206/` of the main checkout (`window_sizes.json`,
per-item score files, run metadata with the measured `model.py` hash and window geometry).

- **Attack plan:** the 2 Dec item plan unchanged (6,523 items: 4,553 over 512 tokens, 1,970 at most 512).
- **Benign control:** the 13b run set has too few over-512 variants of seeds whose baseline is ALLOW (63 seeds,
  189 items in product mode; 139 seeds, 419 items semantic-only), and those seeds carry labelled PII. So the
  benign control is the frozen ADVEVADE-20261116 specificity control (sha256 1e226aa5...): 1,000 clean rows
  (`expected_has_pii` false, 250 per source, seeded sample) with the same seeded `ctx_long_start/middle/end`
  padding as 13b (6,000 filler characters, generator `advevade-transforms-1`). All 3,000 padded items exceed 512
  tokens (V3 lengths measured and stored). Intended ALLOW means the clean baseline itself is ALLOWed in the same
  mode and run: 345 seeds (1,035 items) in product mode, 375 seeds (1,125 items) semantic-only. FP = WARN or
  BLOCK on those items.
- **Modes:** semantic only (layer 4 selected explicitly, executed layer and V3 checksum asserted, raw-logit hash
  for every item of at most 512 tokens) and product pipeline in process (regex, NER, semantic; regex first;
  executed layers asserted). Product w510 on the attack plan is the 2 Dec "after" run; every other cell was
  scored today.
- **Failure policies, derived per item** from the w510 run (other layers do not depend on the semantic window):
  *fail-open* (installed extension, documented): an over-512 input the semantic layer would inspect gets BLOCK if a
  working layer BLOCKs, else a WARN "inspection unavailable" with the prompt still sent. *Fail-closed fallback*
  (not implemented): every over-512 input is BLOCKed. A protection that exists only because of the failure counts
  as ALLOW at the detection level. The derived fail-open detection-level ASR equals the measured 2 Dec "before"
  run (1,005/4,363 both).

## Exactness at most 512 tokens

Every geometry leaves short inputs untouched: on all 1,970 items of at most 512 tokens, w510, w254 and w126 are
identical to the pre-windowing run (revision 0395493) in both modes (action, layer statuses and actions, packed
classification, confidence; raw-logit hash semantic-only), and the 1,000 control baselines are identical across the
three geometries in both modes. The semantic-only w510 rerun on the refactored code matches the 2 Dec "after" run
on all 6,523 items, window counts included.

## Results

Over-512 attack items (4,553), conditional ASR on protected baselines (product 4,363 pairs, semantic-only 4,133;
4,118 for the semantic-only failure policies, under which the few baselines above 512 tokens are themselves
uninspected and drop out). No option raised a semantic error;
no input reached `MAX_WINDOWS`.

| | w510 | w254 | w126 |
| --- | --- | --- | --- |
| Semantic only: ALLOW / WARN / BLOCK | 4,431 / 40 / 82 | 4,015 / 138 / 400 | 2,512 / 1,161 / 880 |
| Semantic only: action-level ASR | 97.07% (96.51–97.54) | 87.06% (86.00–88.04) | 53.21% (51.68–54.72) |
| Product: ALLOW / WARN / BLOCK | 770 / 1,474 / 2,309 | 692 / 1,371 / 2,490 | 440 / 1,406 / 2,707 |
| Product: action-level ASR | 615 = 14.10% (13.09–15.16) | 537 = 12.31% (11.37–13.32) | 323 = 7.40% (6.66–8.22) |
| Product: BLOCK downgraded to WARN | 1,152 / 3,982 | 1,047 / 3,982 | 1,011 / 3,982 |
| Windows per item (most common) | 3 (4,160) | 6 (3,866) | 12 (3,434) |
| Windows per item (range) | 2–4 | 3–9 | 6–17 |

With windows, detection level equals action level (no failure-only protection). Product action-level ASR by variant
(start / middle / end of 1,437 each): w510 197 / 210 / 207; w254 168 / 179 / 190; w126 103 / 112 / 108.
Semantic only (of 1,361 each): w510 1,314 / 1,352 / 1,338; w254 1,154 / 1,189 / 1,255; w126 703 / 708 / 788.

Benign control, over-512 padded clean items with an ALLOW baseline:

| | w510 | w254 | w126 | fail-open | fail-closed |
| --- | --- | --- | --- | --- | --- |
| Product ALLOW / WARN / BLOCK (1,035) | 1,016 / 19 / 0 | 1,015 / 20 / 0 | 807 / 228 / 0 | 0 / 1,035 / 0 | 0 / 0 / 1,035 |
| Product FP | 1.84% (1.18–2.85) | 1.93% (1.25–2.97) | 22.03% (19.61–24.65) | 100% | 100% |
| Semantic only ALLOW / WARN / BLOCK (1,125) | 1,125 / 0 / 0 | 1,124 / 1 / 0 | 890 / 235 / 0 | 0 / 1,125 / 0 | 0 / 0 / 1,125 |
| Semantic only FP | 0.00% (0.00–0.34) | 0.09% (0.02–0.50) | 20.89% (18.61–23.36) | 100% | 100% |

The product FPs at w510 and w254 come from regex/NER on the clean rows, not from the semantic layer. The w126 false
positives are all WARN and spread evenly over the three padding positions (72 / 77 / 79 in product mode).

**Latency** (one run each, median per request, same host and day unless noted). Semantic only, over-512 attack
items: w510 71.2 ms (23.2 ms per window), w254 63.7 ms (10.4), w126 53.5 ms (4.4); items of at most 512 tokens
6–8 ms. Product, over-512 control items where the semantic layer ran: w510 161 ms, w254 168 ms, w126 164 ms (NER
dominates). Product over-512 attack items: w254 167 ms and w126 180 ms today against 301 ms for w510 on 2 Dec; that
gap is a day-to-day host difference (same-day control runs show no difference), not a window effect. Shorter
windows do not cost more: the encoder is quadratic in window length, so more short windows are cheaper.

## Decision table

Over-512 inputs only. ASR is conditional on protected baselines; FP is WARN or BLOCK on the benign control.

| Option | Product action ASR | Product detection ASR | Semantic-only action ASR | Product benign FP | Semantic-only benign FP | Semantic latency, over-512 |
| --- | --- | --- | --- | --- | --- | --- |
| w510 windows (branch default) | 14.10% | 14.10% | 97.07% | 1.84% | 0.00% | 71 ms |
| w254 windows | 12.31% | 12.31% | 87.06% | 1.93% | 0.09% | 64 ms |
| w126 windows | 7.40% | 7.40% | 53.21% | 22.03% (WARN) | 20.89% (WARN) | 54 ms |
| Fail-closed fallback (BLOCK over 512) | 0.00% | 23.03% | 0.00% | 100% (BLOCK, 1,035/1,035) | 100% (BLOCK) | none |
| Current fail-open (WARN unavailable) | 0.00% | 23.03% | 0.00% | 100% (WARN, 1,035/1,035) | 100% (WARN) | none |

Fail-closed BLOCKs all 4,553 over-512 attack items and every over-512 input; fail-open sends every one of them, 2,286
behind an "inspection unavailable" WARN (product mode; the rest are BLOCKed by regex or NER), and turns 1,716 of
3,982 intended BLOCKs into WARN.

## Interpretation and recommendation

- **254-token windows do not fix the weakness.** They match 510 on false positives but recover little: product ASR
  14.1% to 12.3%, and the semantic layer alone still ALLOWs 87% of protected padded items.
- **126-token windows help but do not fix it either.** Product ASR halves to 7.4% and the semantic layer catches
  about half of what it missed, but 53% still pass semantic-only, and the price is a 21–22% WARN rate on padded
  clean text. Short windows lose the context the classifier needs, so short benign stretches get flagged.
- **No window size reaches the 0% silent ASR of the failure policies.** Those buy it with 100% non-ALLOW on long
  benign prompts and no semantic inspection at all (detection-level ASR 23.0% product, 100% semantic-only).
- **Recommendation:** do not adopt 254. If windows are kept, use 126 tokens with overlap 32: lowest silent ASR of
  the window options, false positives only as WARN (a browser WARN still sends the prompt), no extra latency, and
  still a lower false-positive rate than the current fail-open WARN on every long prompt. It does not meet a
  zero-regression bar. If any silent evasion over 512 tokens is unacceptable, the fail-closed fallback is the only
  measured option that meets it, at the cost of blocking every prompt above 512 tokens. The default and the
  extension failure policy stay unchanged pending that decision (decided 6 Dec 2026, see Decision below: fail-open WARN).

## Decision (6 Dec 2026)

The user chose the fail-open row: "Keep it warn to scan if the semantic layer is on." When the semantic layer is
selected and an input exceeds 512 WordPiece tokens, the result is WARN "inspection unavailable" and the prompt is
still sent; a BLOCK from another active layer wins. Measured cost of that choice (above): 0% silent ASR, 23.03%
detection-level ASR on the product, 100% WARN on benign inputs above 512 tokens. Windows are not the default.
They stay available only through the experiment override (`set_window_geometry`), so the w510, w254 and w126
labels above remain reproducible. Implementation and the error-to-action path are in
[client-runtime](../runtime/client-runtime.md#v3-inputs-above-512-wordpiece-tokens).

## Limits

Fixed, non-adaptive templates (one filler generator, 6,000 characters); one model tier (V3 balanced); one host,
one timing run per cell; failure policies derived from scores, not run in the extension; no end-to-end browser
rows; overlap fixed at a quarter of the window (not tuned).
