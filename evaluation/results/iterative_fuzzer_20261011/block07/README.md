# IM07 fixed cached-head continuation

This newly adapted development convergence protocol continues all three retained
QUALITY TRAIN radius0.5 arms from step64 to fixed terminal step512. It adds448
updates per arm with unchanged eta0.03, beta0.9/0.999, epsilon1e-8, objective,
production float32 heads, original-base cumulative delta cap and float64 moments.
There is no intermediate utility selection or rate/radius/seed search.

The frozen upstream source and artifacts remain read-only. `rehydrate` reconstructs
all first64 optimizer states solely from stored normalized gradients and verifies
every moment/variance/increment hash, delta, transported head and full parameter
fingerprint. It persists three resume arrays and their hashes. This arithmetic
audit performs no model, direction, loss, oracle, encoder or dataset decode work.

`continue` requires root's frozen-harness release. All three state64 cached
bootstraps and fresh raw-gradient oracle checks pass before any new update.
New execution is3 continuation segments,1344 optimizer updates,1344 fresh
directions and1347 cached state evaluations (86208 rows,0 encoder/backward).
The retained state64 gradient was input at state63 and is never reused at65.

`score` verifies only the three final512 states through192 ordinary AnalyzePrompt
requests, each explicit layers=[4], with sole successful actual semantic execution,
192 actual encodes and576 encoder blocks. Complete production predictions,
features, logits, losses and counts match cached math. The unchanged CF03 baseline
proof is reused by pinned hashes. Scoring adds192 cached parity rows and3 loss/
oracle evaluations, separately accounted from continuation work.

Utility is terminal512 only: own baseline SUM-loss descent>2e-5, nondecreasing
unweighted clean specificity16 and sensitive recall48, and strict positive
sensitive joint gain. Fixed windows448/480/512 describe progress and saturation;
they are not a constrained stationarity or feature-infeasibility certificate.
This is TRAIN-only developmental evidence, with no heldout/generalization claim,
new fuzzer trajectory, product integration, publication or QUALITYfloor relaxation.

Modes: preflight, focused-tests, rehydrate, continue, score. All evidence is
exclusive-create; failed/partial stages are preserved and cannot auto-replay.
Only setup-only recovery before model work may be authorized once. Commands and
counts are declared in plan.json. Compose uses the existing pinned image with
network none, source read-only and block07 as the only writable bind mount.
