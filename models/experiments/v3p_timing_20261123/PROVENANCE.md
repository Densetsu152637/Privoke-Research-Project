# v3p_timing_20261123

Stage V3-P timing and drift pre-flight (docs/plans/v3-routine-training.md). Local calibration candidates, not for publication.

- Producer: `rust/services/v3-runtime/tests/fit_timing.rs` on branch wt/rust-v3p (from feat/rust-rewrite 937addc), through the stage-22 `Runtime::fit_candidate`, release build, `rust:1.99.1-bookworm`, `--cpus=8`, threads 8.
- Request: frozen BC01 schedule, seed 20261123, 64-step policy, 16 guard rows, layers `[4]` (semantic only; asserted on the request and in the evidence).
- `init/`: bases are `models/experiments/pretrained_v3_20261012/initials/<tier>` (untrained heads). `std/`: bases are `models/standard-releases/privoke-v3-<tier>`.
- Each `<model>-timing-64.json` holds per-scope seconds, L2 from the base, candidate/base/evidence SHA-256.
- Candidates are ignored by Git and the Docker build context.
