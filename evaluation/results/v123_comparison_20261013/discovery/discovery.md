# v1/v2/v3 comparison discovery

Discovery only; no inference, service lifecycle, fitting, scoring, or source changes were performed. This checkout already contains unrelated dirty work, which was left untouched. The comparison should use only existing artifacts and preserve every model's current provenance.

## Artifact set

| Family / tier | Artifact | Status |
|---|---|---|
| v1 efficient | `models/privoke-efficient.json` (SHA256 `c8992bda8a75f5ee7165a3debabaef1a229c4f661be2f5792de65c0aefcf9a5b`) | Current registry checkpoint; v0.3.0 Tiny v1 |
| v1 balanced | `models/privoke-balanced.json` (SHA256 `dcacb490bf19cf771fe4084e7f3484d83daee040609c496c1aef04f0da779b51`) | Current registry checkpoint; v0.3.0 Tiny v1 |
| v1 quality | `models/privoke-quality.json` (SHA256 `c3126ae0ae238d3967226b6c616491fb90e9b766a3fbb6e066203cb92f2ed8c8`) | Current registry checkpoint; v0.3.0 Tiny v1 |
| v2 efficient | — | Unavailable; no checkpoint found. Do not derive or train one. |
| v2 balanced ORIGINAL | `models/experiments/task_query_window_20261012/initials/v2/original.json` (SHA256 `1fca4eff13ac6892395c07b13158761612e7a95cfa6659ba712fcf6e70392ffc`) | `privoke-balanced`, Tiny v2, original checkpoint |
| v2 balanced legacy seed 42 | `models/experiments/task_query_window_20261012/cells/v2-legacy-42/effective-artifact.json` (SHA256 `be458591fb0c88f210d39473e1b05bc2b30a3772faba8070e2bf60670932489d`) | Terminal, revision 1, update receipt present |
| v2 balanced legacy seed 43 | `models/experiments/task_query_window_20261012/cells/v2-legacy-43/effective-artifact.json` (SHA256 `82b58666058076d27d8717f04562063c82ff4575ce5300f763fcbee22eb9a332`) | Terminal, revision 1, update receipt present |
| v2 balanced legacy seed 44 | `models/experiments/task_query_window_20261012/cells/v2-legacy-44/effective-artifact.json` (SHA256 `46ea31e66b178bd56d34a46123eda188ccbb12243a495b973b16d9a572693266`) | Terminal, revision 1, update receipt present |
| v2 balanced window seed 42 | `models/experiments/task_query_window_20261012/cells/v2-window-42/effective-artifact.json` (SHA256 `863408658a5a83d3258bebb044106604cd608bcead88f4c52edd0ac2dd088fd6`) | Terminal, revision 0, no update receipt; 16 guard rows |
| v2 balanced window seed 43 | `models/experiments/task_query_window_20261012/cells/v2-window-43/effective-artifact.json` (SHA256 `f1b4af6d4f917c2311fddf22a2b594d7622c4d94a419f6529856b6228f5cc418`) | Terminal, revision 0, no update receipt; 16 guard rows |
| v2 balanced window seed 44 | `models/experiments/task_query_window_20261012/cells/v2-window-44/effective-artifact.json` (SHA256 `17f8bd81641843878925ed919f36a332bed4a584fb64c5a37e4ff1084e256bf4`) | Terminal, revision 1, update receipt present; 16 guard rows |
| v2 quality | — | Unavailable; no checkpoint found. Do not derive or train one. |
| v3 efficient | `models/experiments/pretrained_v3_20261012/final-models/efficient/` | Fixed FULL seed 42 export, applied and guard passed; model SHA256 `7584892ff85ff6530a7199dc17e3da904c308f5f425238e7af17423a495d26d6`, manifest SHA256 `3e60f251144c975dbf947d06bc25e0e35ae56006fae3c8d08af1f6add444bc0b` |
| v3 balanced | `models/experiments/pretrained_v3_20261012/final-models/balanced/` | Fixed FULL seed 42 export, applied and guard passed; model SHA256 `4fbc23e20cf222d08703bbbb714fb5e24d054343f880d671e3fc90ed85f085d0`, manifest SHA256 `bb1627fa5cdde65dc4d313e0525f1ee4d2f59c697fe0d1a9bdbd56e57f91de1f` |
| v3 quality | `models/experiments/pretrained_v3_20261012/final-models/quality/` | Fixed FULL seed 42 raw candidate, rejected by guard; model SHA256 `89a86c1d031f6cdf7a94afb5adeb2ad36e5fef0449d66a58f36a6f4ca9a0d62d`, manifest SHA256 `812f24d35c99f2f6b77e692d3dfd2cb7f95bc3cbab8ad8df401bfca6dace1a1d` |
| v3 quality ORIGINAL control | `models/experiments/pretrained_v3_20261012/initials/quality/` | Separate ORIGINAL control, not the rejected raw candidate; 17,493,780 parameters; model SHA256 `57af677fadb69013a749ff1dce2159cb3191de8c386705dbba278e38231532ac`, manifest SHA256 `c86f710946090e31cb9b15d2e2fc476fb23ac74286cbae59e4d5aa286c90210e` |

This gives 14 artifact snapshots: three current v1, one v2 ORIGINAL, six v2 terminal candidates, three fixed v3 exports, and one separate v3 quality ORIGINAL. The requested v2 selection is deliberately all existing balanced terminal artifacts, not a score-selected seed. TW01 records 12 fits total (six v1 and six v2 across legacy/window scopes and seeds 42/43/44), with five known no-update and seven selected terminal outcomes. Its later scoring stopped after seed-42 safety regressions; it did not complete an all-candidate analysis or authorize release. Its prior scores are not evidence for this comparison and must not be reused. The seed/window JSON declares 16 guard rows for each window cell; this is the configured guard set, not a claim that all guard rows passed.

All v3 exports bind protocol SHA256 `06f272f2a2b305fddebc17899b82d1e208a14398fdbdc6b34de0726b7931e273`, post-fit audit amendment SHA256 `fc22e6d4c3d34d31903b051550a3f87e9ea5a8332a8e495141cefb940259e9c7`, and analysis provenance SHA256 `ca48c245b9018e95f09ef7051438e3a20be0c7eb2d542698fbcfe7d82d2fb939`. Use the fixed FULL-42 exports as the predeclared tier checkpoints; retain quality as a raw rejected candidate and compare the effective ORIGINAL quality only as a separate control. Do not choose another seed based on comparison results.

## Shared evaluation inputs

The maintained v3 endpoint scorer defines the existing common fixtures (paths and hashes below); each model must receive the complete 934-request set. There are 927 eligible rows per model, with seven ambiguous hazard rows retained in the requested denominator and explicitly marked ineligible. Do not silently filter overlength inputs.

| Fixture | Path | SHA256 | Requested / eligible |
|---|---|---|---:|
| Primary context | `evaluation/results/accelerated_all_surfaces_20261010/input-preparation/assessment-renditions/context-integrated-1.jsonl` | `47abc757af20bde769aff04405c8706ee054b999a4339c0c1fec0199bd82e629` | 320 / 320 |
| Context validation | `evaluation/results/iterative_fuzzer_20261011/block01/validation.jsonl` | `67e7dfddc3a136b5c9178a22198937758564473da9d46ef0b666e6ea70d5069c` | 64 / 64 |
| Binary development | `evaluation/results/locked-public/development.jsonl` | `65bf02af1f9f7167a5aa5eaaa8aeac54111c90d009585ed36570d3ce0a635095` | 502 / 502 |
| Hazard fixtures | `evaluation/results/contextual_fixtures_20261004_v1/support/fixture.jsonl` | `d6c7d5d87235cd6b0f9d24eac43b30c3ace9f0bf4f421ef5d5d812de79827a17` | 48 / 41 |

Across 14 snapshots this is 13,076 requested cases and 12,978 eligible cases. Keep the 320/64 development-context measures primary and binary/hazard measures secondary as in the v3 protocol. Preserve per-case request/response and error reasons; report denominators by fixture and model.

## Runner and device compatibility

The existing host runners are family-specific. `evaluation/privoke_eval/pretrained_v3_scoring.py` sends explicit nonempty semantic-only `layers=[4]` and asserts the actual returned semantic layer and v3 identity (eight identity fields). `evaluation/privoke_eval/task_query_window_study.py` also sends `[4]` and checks semantic execution plus four Tiny identity fields, but hardcodes `privoke-balanced` in its catalog/composition and cannot run all v1 tiers. The response schemas differ: Tiny returns four identity fields while v3 adds architecture, backbone hash, tokenizer hash, and parameter count. Runtime records `compute_device`; a shared comparison adapter must preserve these family-aware checks, require actual returned `layers == [4]`, validate full model identity, and assert every inference actually ran on CPU rather than trusting a requested device setting. Do not modify or reuse either old study’s scoring outputs.

CPU inference is feasible with the existing runtime: `RuntimeServer` accepts CPU (default) and has CPU preflight support; the host v3 environment has Python 3.11, CPU Torch 2.11, Transformers 4.57.6, tokenizers 0.22.2, safetensors 0.8, NumPy 1.26, gRPC and protobuf. It is suitable for orchestration and fixture processing. Tiny inference remains served through the runtime/catalog path; v3 uses the pretrained-v3 runtime/image. No Docker services were started during discovery. For a later comparable latency track, use the same host/device, CPU thread settings (OMP/BLAS/Torch one thread), batch size one, exclude cold startup/model loading, use a fresh process per model, and freeze warmup/repetition counts before execution (root suggested 10 warmups and 30 fixed-case repeats). Record native tokenizer/config caps, truncation/cap indicators, rejected requests, and actual response device; keep every requested fixture row in the ledger. Existing cross-version memory benchmarking was not found; add a consistently sampled runtime/process memory measure after warmup if memory is a requested comparison dimension.

## Safe implementation location and recommendation

No maintained unified v1/v2/v3 comparison runner exists. If separately authorized, add a new host-only runner at `evaluation/run-v123-comparison.py`, implementation at `evaluation/privoke_eval/v123_comparison.py`, and tests at `evaluation/tests/test_v123_comparison.py`. Stage private catalog/checkpoint copies under a new ignored run directory such as `models/experiments/v123_comparison_20261013/`; never write into TW01 or the prior v3 study. Put logs and case ledgers under `evaluation/results/v123_comparison_20261013/`. These locations are outside the frozen v3 closure. The v3 service closure enumerates `.py`/`.proto` below `shared/python`, `shared/proto`, `extension/client-runtime/src`, `services/privoke-fuzzer/src`, and `services/pretrained-v3/src`; its frozen 165-file source closure additionally pins evaluation controller/scorer/CLI/helpers, compose/Docker inputs, generated client modules, and tests. Do not change those paths or old protocol/amendment files.

Recommendation: compare exactly the 14 existing snapshots listed above, mark v2 efficient and quality unavailable, and label the v2 candidates with scope/seed/revision rather than selecting a seed by score. Keep the rejected v3 quality FULL-42 candidate and effective ORIGINAL quality as distinct rows. Freeze CPU/device, fixture, timing, memory, and truncation rules before any scoring. Discovery did not run inference and produces no performance ranking.
