# SR01 work and staged release contract

Status: ready for root review, numerical release false. Production/test/preparer
revision is the 25-file `production-freeze.json`. No teacher prediction truth is
established by the manufactured references in this directory.

The fixed bank is extracted metadata-first by `evaluation/prepare-sensitive-retention.py`
from accepted permanent TRAIN bytes and independently accepted 200-row labels.
`sensitive_retention.validate_bank` enforces its independent content constant.
Teacher bytes are the immutable block01 ORIGINAL artifacts, authenticated before
loading and matched to loaded artifact data, identity and parameter inventory.
The source/guard exclusion provenance remains the accepted TC02 positive TRAIN
source superset; no new text, endpoint keys or protected payload reads occur.
BC01's independent full 640-row commitment remains checked at service/trainer.

Reference generation is a separately authorized later operation. Its actual
entrypoint is runtime `reference_preparation.prepare_references`, using
`AnalyzePrompt`, explicit request layers `[4]`, actual sole returned execution
and SAME-prediction observer logits. `pipeline.py` explicitly passes the scoped
binding into worker closures; ContextVar propagation is not assumed. Failure
resets the token and default next calls. A completion callback permits the future
owner to durably retain attempted/completed rows and failures; the owner must
actually install that durable recorder and count partial attempts. No additional
public protobuf/RPC interface is required. Calls through this helper with real
models are prohibited until root releases them.

Only after real reference output is reviewed may root accept a profile manifest
and independently configure its SHA on both fuzzer and runtime. The fuzzer and
direct trainer require `FUZZ_RETENTION_MANIFEST_SHA256`; runtime requires
`PRIVOKE_RETENTION_MANIFEST_SHA256`. Request self-pins do not establish reference
truth. The four sidecars BANK/REFERENCE/MANIFEST/TEACHER and trusted pin are bound
before logical/physical reservation, recovered receipt lookup or runtime model
access. The active artifact must match that same manifest. Immutable release
bytes, not a caller-owned mutable map, travel through generation/training.

The manufactured bank is genuine accepted TRAIN membership, but manufactured
reference baselines, synthetic losses, counters and responses are deliberately
not actual ORIGINAL outputs. Their manifest must NEVER be installed as a real
training trusted pin. Constructed artifacts use genuine shape/inventory contracts
and manufactured zero deltas in isolated temporary stores; receipt success is
consumer compatibility only, not an encoder-changing canary.

Successful-fit accounting uses K eligible rows (at most 200). These are distinct
units and overlap; never add semantic declaration rows to backend forward rows:

| Unit | Gate-only | Hinge | Source |
| --- | --- | --- | --- |
| Declared main/legacy guard semantic rows | 64+16+16 | 64+16+16 | runtime `training.py`, actual returned phase ledger |
| CURRENT main NumPy rows | BASE 64+FINAL 64 | BASE 64+FINAL 64 | `_compute_full_adam_batch`, reused predictions for losses |
| CURRENT legacy guard NumPy rows | BASE 16+candidate 16+reference 16 | same | `_heldout_metrics`; reference is prefit CURRENT |
| CURRENT auxiliary NumPy safety rows | BASE K+FINAL K | BASE K+FINAL K | `base_original_train_safety`, `original_train_safety` |
| Main Torch gradient rows | 64 steps times 64 | same | `full_adam_training.fit_full_adam` |
| Auxiliary Torch gradient rows | 0 | 64K | separately normalized auxiliary call |
| Auxiliary forward/backward microbatches | 0 | 64 ceil(K/32) each | independent observer counters |
| Capability backward | one scalar, no encoder rows | same | `compute_training_batch` CPU autograd check |
| ORIGINAL reference generation | separate later 200/profile | same shared reference | `prepare_references`; not a fit cost |

At eighteen prospective successful fits, main NumPy rows are 2,304, legacy guard
rows 864 and auxiliary safety rows at most 7,200. Declared semantic rows 1,728 are
another overlapping ledger. Main Torch rows are 73,728, and nine hinge fits at
K=200 add 115,200 auxiliary gradient rows in 4,032 microbatches. Scalar capability
backwards 18 are separate. These ceilings exclude opaque partial-failure work;
observed attempted/completed counters and unknown flags govern actual accounting.
Cancelled/raising paths retain completed Adam trace, auxiliary lower bounds and
NumPy completion uncertainty rather than claiming full successful work.

ORIGINAL NumPy/Torch parity is computed from the already required auxiliary Torch
call only when CURRENT fingerprint equals ORIGINAL. It adds no teacher forward.
Later changed CURRENT calls remain auxiliary work, not teacher generation.
Separate main/auxiliary losses, normalized gradient norms and dot products are raw
diagnostics. Coefficient 1 hinge has no epsilon/deadband. Prospective parity and
meaningful-activation thresholds are diagnostic only, frozen in root's pilot
outline. No endpoints select coefficients, masks, references or thresholds.

Validation boundary: six shared, seven runtime fake/analytic, four fuzzer focused,
135 integrated fuzzer and one Go validator tests passed. These do not execute a
real encoder. The manufactured actual constructor exercises complete raw/source,
header, immutable release, ordered opaque guard and publication restoration;
the retained updater additionally uses actual artifact application and SQLite
receipt handlers in temporary directories. The isolated projection unit test
mocks the candidate-route validator and is not the complete consumer proof.
New auxiliary partial/cancellation semantics were source-reviewed, not exercised
by a genuine failing model fit. Real readiness remains unverified.

Integration order after feature acceptance: root-authenticated actual semantic
ORIGINAL reference generation (<=600 attempted forward rows, counted partials);
root acceptance/configuration of trusted hashes; frozen matched physical TRAIN
pilot protocol with measured timing; six genuine first canaries included once
within an 18-fit ceiling; only admitted canary evidence may release remaining fits.
No stage is released by this record. A canary must establish real encoder change,
raw trace/loss/gradient diagnostics, exact publication/restoration, actual receipt
identity and active runtime artifact binding. Root owns release and later
development qualification, whose strict gain and protections stay unchanged.
