IM01 is ready for review. Recommendation: improve the training method, then use a fresh manager. No qualified learned candidate.

| Tiny profile | HEAD accepted / rejected | FULL accepted / rejected | Validation joint baseline → final | Assessment joint baseline → selected → final | Selected harms |
|---|---:|---:|---:|---:|---:|
| balanced | 58 / 3 | 0 / 61 | 10 → 6 /64 | 63 → 63 → 15 /320 | 0 |
| efficient | 58 / 16 | 0 / 73 | 9 → 3 /64 | 39 → 39 → 19 /320 | 0 |
| quality | 48 / 10 | 0 / 57 | 8 → 6 /64 | 43 → 43 → 45 /320 | 5 |

384 real fits:193 HEAD,191 FULL;164 accepted,220 quality rejected. One additional admission rejection occurred before training. All scored nonS0 joint exactness remains zero. Quality selected slot10 is a limited clean-only gain and fails broader reused assessment with five new harms.

All profiles exceeded100 distinct-batch fits and met the frozen plateau rule. Early stops replaced the75-minute target; combined trajectory wall time was19.47 minutes including inference/recovery. Endpoints are historically reused development data with provisional labels, not untouched confirmation. Protected final data was not read.

Next control: FULL .003 versus .03, freshly recomputed before unchanged .05 clipping; HEAD .03 and all gates unchanged, original baselines and matched seeds/batches. FULL-step reduction is a hypothesis; zero personal-disclosure joint exactness also requires representation/target/curriculum diagnosis.

Three independent audits passed, reconciling6,602,320 exact publication coordinates and retained best artifact file hashes. Five controller boundary tests passed. Source remains250780ae13fd2687c7deae1b99a4c065d6d6ae64 with empty tracked diff. All15 task containers stopped;15 volumes and immutable images retained; unrelated builder untouched. Root owns review, cleanup and next implementation.

Authoritative details: result.json; summary.json; resource-inventory.json; evidence-manifest.json; per-profile independent-audit.json, selection.json, selected-artifact.json, plateau-decision.json and closed journals. Root acceptance timestamp/hashes and PC01 disposition: pre-fit-acceptance.json. Operational amendments/failures are preserved.
