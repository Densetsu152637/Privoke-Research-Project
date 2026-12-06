# Stage 13a pre-registration amendment (6 December 2026)

Amends [the 3 December pre-registration](s13a-preregistration-20261203.md). Committed after the pilot sheets were returned and validated, and **before** any agreement statistic was computed and before any PriVoke run on these items. Nothing else in the pre-registration changes.

## 1. Three annotators instead of two

- **Was:** 2 annotators (A, B) and 1 adjudicator (D2, 3 Dec 2026).
- **Now:** 3 annotators (A, B, C) and 1 adjudicator. The coordinator recruited a third annotator before the pilot. The user approved grafting C into the packet on 6 Dec 2026.
- **Agreement:** unchanged rule, now with three pairs. Cohen's kappa for every pair (A-B, A-C, B-C) and Fleiss' kappa across all three, as `compute_iaa.py` already does for three or more sheets.
- **Pilot gate:** unchanged bar. `compute_iaa.py --min-kappa 0.6 --fields sensitive,audience,action` fails when **any** pair's kappa or the Fleiss kappa for a listed field is below 0.6.
- **Adjudication:** a human decides every item on which the annotators disagree, as before.

## 2. Packet: C grafted in, A and B unchanged

- The packet was rebuilt with the same sampler, input, seed `20261024`, default id salt (commitment `02db113b…`) and `--annotators A B C`.
- `key/sampling_key.jsonl`, `pilot_A`, `pilot_B`, `main_A` and `main_B` are **byte-identical** to the 3 Dec pin. Each annotator's order comes from its own seed `20261024:order:<split>:<annotator>`, so adding C does not move A or B.
- New hashes: `sheets/pilot_C.csv` `96d15fc3…`, `sheets/main_C.csv` `ec57199f…` (full values in `s13a/packet_manifest.json`). The superseded A/B manifests are kept locally under the ignored packet directory.
- **Disclosed deviation:** the blank `pilot_C` was distributed before its hash was pinned. The returned `pilot_C` has the same 30 item ids and byte-identical texts as the pinned pilot, in exactly the order the seeded sampler produces for annotator C, so the blank is reproducible from pinned inputs. `main_C` is pinned here before any main sheet is sent.

## 3. Mechanical corrections to returned pilot sheets

The user authorised fixing obvious typos on 6 Dec 2026. Only `categories` tokens outside the schema-2 vocabulary were changed. No other cell changed (checked value by value).

| Sheet | Items | From | To |
| --- | --- | --- | --- |
| pilot_B | 1 | `THIRD PARTY` | `THIRD_PARTY` |
| pilot_B | 1 | `IDENTITIY` | `IDENTITY` |
| pilot_C | 3 | `SEXUALITY` | `SEXUAL` |

The originals and a per-item log (`corrections.json`, with original and corrected hashes) are kept locally under the ignored returned directory. The record reports these corrections.

## 4. Guideline and examples

- **Examples (D12):** unchanged, **no worked examples**. The user reconfirmed this on 6 Dec 2026.
- **Guideline wording:** the coordinator gave the annotators a participant-friendly rewording of guideline v2.1 that keeps its definitions and criteria. The record cites that version once it is committed.

## 5. Agent exposure

- The three completed pilot sheets were attached to the root agent's conversation by the user, so their contents entered an agent's context outside `compute_iaa.py`.
- No agent produced, suggested or changed a label, apart from the authorised typo corrections above.
- No agent has seen any PriVoke output on these items.

## 6. Repeat pilot (round 2), pinned before it is sent

- **Round 1 result:** the gate failed. Fleiss kappa was audience 0.61 and action 0.56; the lowest pairs were audience 0.57 and action 0.40, both A-B. Sensitive (0.76) passed. Under the pre-registration this allows one guideline revision and one repeat pilot.
- **Round 1 cell selection, disclosed:** the 90 non-main items are one per quota cell, and the allocation broke remainder ties by cell name. Round 1 therefore took the 30 alphabetically last cells (RELIGION, SEXUAL, THIRD_PARTY and part of POLITICS), not a random draw across categories, and `--pilot-seed` could not change it.
- **Sampler change** (`sample_annotation.py`, tests in `test_sampling.py`):
  - `--pilot-exclude-key` leaves an earlier packet's pilot cases out of the pilot draw.
  - With `--pilot-seed`, quota-mode pilot ties are broken by a seeded draw instead of by name.
  - The main sample and the 3 Dec packet are unchanged; `--verify-against` on the 3-annotator packet still matches.
- **Round 2:** `--pilot-seed 20261206 --pilot-exclude-key <round-1 sampling_key.jsonl>`. 30 items with no overlap with round 1 or main, 15 sensitive and 15 not, covering FINANCIAL, CRIMINAL, LOCATION, CHILD, POLITICS, IDENTITY and HEALTH. Hashes are in `s13a/packet_manifest_pilot_r2.json`; round 2's sheets are distributed only from that pin.
- The round-2 gate, fields and bar are unchanged. If round 2 fails, the record reports that, and the main round proceeds only with the user's documented decision.
