# PH3-OVERALL-BENCHMARK-SUMMARY-01

Exact user prompt: “so now overall, how do the v1 vs v3 models compare when doing benchmarks?”

2026-10-13, Australia/Sydney. Ready for root review. Bounded read-only synthesis; no new benchmark, model access/inference, tuning, research or source/Git mutation. Observed HEAD `912ff9d858b813eb21f99dcea81628b2f249a35f`; exact tested source provenance remains the retained working-tree source closure, not HEAD alone.

Sources opened:

- `docs/privacy-head-training-v3.md` SHA256 `fb657addfb289c96053e6285bb24ce409e2de2253d5b3a5afa16ec4ecea1fac6`, fresh results at lines142–207.
- `docs/model-generation-comparison-20261013.md` SHA256 `2c86942e473332da9ef16086f9e0c4759665352085fb06bc1c2051cbe277c130`, old inventory/results at lines9–146 and serving memory at148–220.
- Accepted current `evaluation/results/privacy_heads_v3_20261013/comparison/analysis.json` SHA256 `98edb4166bf97742d9c766456ffc14b5d8af20bf205f00486fa54584183699ce`. Host stdlib JSON calculation independently divided integer counts by the declared denominators and divided V1/V3 unrounded RPC medians; exit0.

## Verified current V1 → PH3 V3 values

| Tier | Joint % /1560 | Category-bearing joint % /720 | Category macro F1 | Sensitive recall % /810 | Clean specificity % /750 | RPC p50 ms | V1/V3 p50 ratio |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Efficient | 3.27 → 22.95 | 0 → 8.89 | 0.0000 → 0.5316 | 74.69 → 94.20 | 48.00 → 75.20 | 12.4893 → 4.1164 | 3.0340 |
| Balanced | 6.73 → 25.38 | 0 → 10.69 | 0.0000 → 0.5967 | 78.27 → 93.46 | 89.87 → 69.33 | 13.60135 → 3.8355 | 3.5462 |
| Quality | 1.41 → 23.08 | 0 → 6.67 | 0.0149 → 0.4443 | 87.53 → 81.85 | 10.93 → 65.87 | 35.7665 → 10.0945 | 3.5432 |

The current PH3 V3 checkpoints contain newly trained privacy heads with ORIGINAL encoder/pooler frozen. They are distinct from older FULL42 checkpoints. Fresh comparison: 1,560 short assistant-provisional synthetic rows in 35 groups; six packages, 9,360 requests, zero errors. Sensitivity here is contextual disclosure detection, including 90 category-empty S1 rows. Related renditions are not independent cases. CPU medians are descriptive accuracy-loop observations; speed ratios do not isolate architecture/backend effects or establish SLAs.

## Suggested user-facing synthesis

**The newly trained V3 models beat V1 on overall correctness and category recognition in the fresh benchmark, but there are meaningful tradeoffs.**

All entries below are **V1 → newly trained V3** on the same 1,560 synthetic cases:

| Tier | Overall joint correct | Category macro F1 | Sensitive recall | Clean specificity |
| --- | --- | --- | --- | --- |
| Efficient | 3.3% → 22.9% | 0.000 → 0.532 | 74.7% → 94.2% | 48.0% → 75.2% |
| Balanced | 6.7% → 25.4% | 0.000 → 0.597 | 78.3% → 93.5% | 89.9% → 69.3% |
| Quality | 1.4% → 23.1% | 0.015 → 0.444 | 87.5% → 81.9% | 10.9% → 65.9% |

“Joint correct” requires sensitivity, complete categories, visibility and an allowed action to agree. [Fresh results](../../../../docs/privacy-head-training-v3.md#fresh-six-model-comparison-ph3-fresh-r1).

**V3 balanced leads on joint correctness and category F1. V3 efficient leads the new V3 models on sensitive recall and clean specificity.** Quality does not win automatically because it is larger. Balanced also produces more false alarms than V1 balanced, while quality misses more sensitive cases than V1 quality. Category-bearing joint correctness rises from zero to 8.9%/10.7%/6.7%, so substantial classification gaps remain.

V3 also had roughly **3–3.5× lower median CPU RPC latency** in this run: 4.1/3.8/10.1 ms versus 12.5/13.6/35.8 ms. These are descriptive measurements. The older serving benchmark found much larger V3 process memory: about 763–853 MiB peak versus 70–79 MiB for V1, including backend overhead. [Serving costs](../../../../docs/model-generation-comparison-20261013.md#cpu-cost-and-process-memory).

The broader older benchmark tested **different FULL42 V3 checkpoints** and showed mixed contextual accuracy plus higher binary specificity but lower sensitive recall. The new PH3 heads have not been tested on those older binary/hazard fixtures; those results cannot be transferred to them. The current synthetic gains support continued V3 research, not a production-safety or causal architecture claim.

## Reporting boundaries

Use metric-specific leaders, not a universal winner. Preserve balanced specificity and quality recall regressions, low absolute category-bearing joint performance and individual action regressions. Do not pool old/current fixtures or compare their percentages as a training trajectory. No new recommendation for deployment or quality tuning is supported. Source citations in the root response should point directly to the two maintained reports above.
