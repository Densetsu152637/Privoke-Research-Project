# CF02 standalone cached-head probe

Preparation only until root releases the frozen harness and PC26 review is resolved.
No product policy, admission, publication, label or gate changes are made here.

The fixed experiment is three frozen QUALITY TRAIN fixtures, two cumulative delta
caps (0.05 and 0.5), and 64 projected Adam steps per fit. Eta=0.03,
beta1=0.9, beta2=0.999 and epsilon=1e-8. Moments are float64. Directions use
the existing negative-loss-gradient convention and exact production float32 head
forward/decoder. The objective remains class-balanced summed category BCE plus
sensitivity/visibility CE. Every next direction sees the previous transported
state; there is no restart, rate/radius search or best-checkpoint selection.

The cap applies to cumulative float32 **delta coordinates**, as in legacy local
SGD. It is not an exact candidate-to-base parameter box: float32 addition and
round8 can make candidate displacement slightly exceed the cap. Both are
reported. Candidate transport is float32(round(float32(base)+float32(delta),8)).

Captured head evaluations call the unchanged production `_predict_numpy` with
a facade returning a captured feature. They are counted as cached feature reads,
never encoder executions or semantic RPCs. Ordinary production BASE/FINAL
semantic scoring is a separate, released stage with 576 explicit layers=[4]
AnalyzePrompt calls and actual encoder/block instrumentation.

Modes are `preflight`, `toy-tests`, `fit`, and `score`. Real stages require a
root-issued `root-release.json` binding the frozen `harness-pins.json` SHA256.
Outputs are exclusive-create and real stages refuse replay. Partial results and
failure counts are retained; no automatic fit or scoring retries occur.

Compose uses the already pinned runtime image, network none, read-only repository
and image filesystem, and only this output directory writable. Run commands and
the complete accounting/acceptance contract are in `plan.json`. No install,
image build, live RPC, guard call or publication is part of this experiment.
