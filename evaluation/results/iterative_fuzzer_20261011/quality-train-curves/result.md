QC01 final-r1 — ready for root review.

The five fixed rates produced no candidate satisfying the complete TRAIN conjunction in any of the three cases (0/15). All nine candidates that reduced loss lowered sensitive recall. Both additional smaller rates produced zero joint exact matches in every case.

Exactly three new offline diagnostic gradients, six backward microbatches and1,152 successful explicit semantic-only AnalyzePrompt row calls were executed. No guard, live RPC or publication calls occurred. Raw gradients, first-three transported deltas/candidates and historical losses reproduced; maximum historical loss gap 4.440892098500626e-16.

| Slot | Rate | TRAIN loss | Clean correct/16 | Sensitive correct/48 | Joint/64 |
|---|---:|---:|---:|---:|---:|
| 0002 | 0 | 7.1557944641 | 2 | 37 | 0 |
| 0002 | 0.003 | 25.5799936917 | 4 | 35 | 1 |
| 0002 | 0.00075 | 10.3459841573 | 16 | 7 | 4 |
| 0002 | 0.0001875 | 5.8215857567 | 16 | 22 | 3 |
| 0002 | 4.6875e-05 | 6.5219317531 | 6 | 29 | 0 |
| 0002 | 1.171875e-05 | 6.9791680239 | 2 | 34 | 0 |
| 0050 | 0 | 7.2774366479 | 2 | 41 | 0 |
| 0050 | 0.003 | 26.1845388459 | 0 | 45 | 0 |
| 0050 | 0.00075 | 10.5346544017 | 16 | 5 | 4 |
| 0050 | 0.0001875 | 5.7638059125 | 16 | 20 | 2 |
| 0050 | 4.6875e-05 | 6.5605915745 | 6 | 36 | 0 |
| 0050 | 1.171875e-05 | 7.0774230377 | 2 | 39 | 0 |
| 0100 | 0 | 6.9910340427 | 2 | 34 | 0 |
| 0100 | 0.003 | 25.0228096916 | 3 | 42 | 0 |
| 0100 | 0.00075 | 9.7861868322 | 16 | 4 | 4 |
| 0100 | 0.0001875 | 5.7472657394 | 16 | 19 | 5 |
| 0100 | 4.6875e-05 | 6.4051718451 | 4 | 27 | 0 |
| 0100 | 1.171875e-05 | 6.8273428343 | 2 | 33 | 0 |

Recommend separately reviewing a coefficient-one union decision-margin auxiliary added to the existing summed-category objective. This tests direction/decision alignment; existing mean-category margin mode changes an additional factor. No auxiliary was tested here. The preupdate quality exact floor remains an independent barrier.

Three correlated TRAIN cases support only this bounded inference. Product/source/docs and all13 frozen input files are unchanged. The exact task container was removed; task container/network/volume postchecks are empty (exit0), images retained. Full details, hashes and commands are in result.json, reconciliation.json and artifact-manifest.json.
