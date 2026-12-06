# E2EOVH-20261207: end-to-end runtime overhead

Scope: per arm: see arm_scope_labels

## Header

- Build: branch feat/asiaccs-s13f, sha f5730020bbcb6e0365ed2984bb6effe3e5745038, clean True
- Run dates: 20261206
- Seed of the randomised arm order: 20261207; repeats per arm: 5; one lane
- Interfaces: chatgpt-conversation, claude-completion
- Threat: Protection that costs too much leads users to turn it off, a bypass driven by usability.
- Defense: Local inference and configurable layers.
- Experiment: Browser timing in five arms (A0 no extension, A1 all layers off, A2 regex+NER, A3 semantic only, A4 full pipeline), single lane, idle host.
- Metric: p50, p95 and p99 latency from page submit to receiver arrival (or block decision), with bootstrap intervals; CPU and memory of the browser and runtime process trees.
- Evidence: The E2EOVH record.
- Clock: t_submit_ms is performance.timeOrigin+now() in the page; t_receiver_ms is time.time_ns() in the receiver; a constant bias cancels in arm minus A0, and each sub-block records the receiver-minus-page offset before and after (drift is checked).
- CPU definition: percent of one logical core (may exceed 100) used by the browser tree (plus the runtime tree for A2-A4) between the process snapshots taken just before and just after a send, including the 150 ms settle pause
- Guard: CPU <= 25%, GPU <= 15%, no foreign Python, cargo or Docker workload

## Arms

| Arm | Configuration | Layers | Layer selection | Scope label |
| --- | --- | --- | --- | --- |
| A0 | no extension | none (no request) | no extension | product pipeline (installed extension, end to end) |
| A1 | every layer toggle off | none (no request) | none (every toggle off, no request) | product pipeline (installed extension, end to end) |
| A2 | regex and NER | regex, ner | regex+ner | product pipeline (installed extension, end to end) |
| A3 | semantic only | semantic | semantic layer only | product pipeline (installed extension, end to end) |
| A4 | full pipeline | regex, ner, semantic | regex+ner+semantic | product pipeline (installed extension, end to end) |

## Browsers

| Browser | Platform | Status | Reason |
| --- | --- | --- | --- |
| chrome | windows | run |  |
| edge | windows | run |  |
| firefox | windows | not_run | Firefox 134.0.2 is older than the add-on's strict_min_version 142.0 |
| chromium-linux-container | linux | not_run | the Stage 13b machinery launches installed Windows browsers (ctypes, taskkill, CREATE_NO_WINDOW, a host supervisor); a Linux container platform needs a separate launcher and was not built within the 30-minute allowance |

## Paired overhead (headline): receiver latency minus A0's receiver latency of the same (repeat, prompt), ms

Receiver latency in A2-A4 covers only the prompts that arm allowed, a different subset per arm, so plain arm-minus-A0 differences are not paired; the headline table restricts A0 to the same (repeat, prompt) ids.
Quantiles are taken over the paired differences; intervals are a cluster bootstrap over (repeat, prompt).

| Arm | Browser | Interface | pairs | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |
| --- | --- | --- | --- | --- | --- | --- |
| A1 | chrome | chatgpt-conversation | 200 | 0.7 [0.7, 0.7] | 1.5 [1.0, 1.8] | 2.0 [1.6, 3.0] |
| A2 | chrome | chatgpt-conversation | 144 | 30.4 [30.1, 31.0] | 40.8 [39.3, 45.5] | 54.8 [40.9, 1546.6] |
| A3 | chrome | chatgpt-conversation | 70 | 8.8 [7.7, 20.2] | 226.8 [121.3, 269.9] | 288.0 [219.5, 328.2] |
| A4 | chrome | chatgpt-conversation | 60 | 36.7 [34.1, 53.2] | 269.7 [111.2, 359.4] | 386.1 [260.4, 429.8] |
| A1 | chrome | claude-completion | 200 | 0.7 [0.7, 0.7] | 1.3 [1.1, 1.7] | 2.1 [1.4, 2.3] |
| A2 | chrome | claude-completion | 145 | 30.5 [30.0, 30.8] | 41.0 [39.5, 44.0] | 71.1 [41.7, 89.8] |
| A3 | chrome | claude-completion | 70 | 7.4 [7.0, 8.4] | 186.5 [59.4, 277.5] | 292.2 [182.0, 325.1] |
| A4 | chrome | claude-completion | 60 | 43.3 [34.9, 47.8] | 315.4 [92.7, 373.1] | 389.9 [225.8, 417.4] |
| A1 | edge | chatgpt-conversation | 200 | 0.7 [0.7, 0.8] | 1.1 [1.0, 2.0] | 2.3 [1.4, 3.5] |
| A2 | edge | chatgpt-conversation | 143 | 30.4 [30.0, 31.0] | 41.1 [39.0, 43.0] | 631.9 [42.1, 1061.0] |
| A3 | edge | chatgpt-conversation | 70 | 7.8 [7.4, 8.7] | 238.0 [119.2, 335.3] | 345.5 [237.8, 368.2] |
| A4 | edge | chatgpt-conversation | 60 | 43.5 [34.7, 55.2] | 247.5 [102.7, 311.7] | 333.2 [237.7, 368.4] |
| A1 | edge | claude-completion | 200 | 0.7 [0.7, 0.8] | 1.1 [1.0, 1.6] | 2.1 [1.3, 2.4] |
| A2 | edge | claude-completion | 145 | 30.0 [29.7, 30.2] | 40.6 [34.2, 41.3] | 43.2 [40.9, 45.2] |
| A3 | edge | claude-completion | 70 | 7.9 [7.3, 16.2] | 197.5 [39.1, 251.0] | 288.9 [161.5, 373.3] |
| A4 | edge | claude-completion | 60 | 34.6 [33.7, 46.1] | 181.6 [117.9, 260.2] | 275.8 [176.7, 301.4] |

### Sensitivity (a): the same, without the first timed send after a runtime start

A block's first send is flagged when the supervisor was (re)started just before it (block 0 and the blocks after A0). The headline above keeps those sends.

| Arm | Browser | Interface | pairs | first sends excluded | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | chrome | chatgpt-conversation | 200 | 0 | 0.7 [0.7, 0.7] | 1.5 [1.0, 1.8] | 2.0 [1.7, 3.0] |
| A2 | chrome | chatgpt-conversation | 144 | 0 | 30.4 [30.1, 31.1] | 40.8 [38.9, 45.5] | 54.8 [40.9, 1546.6] |
| A3 | chrome | chatgpt-conversation | 70 | 0 | 8.8 [7.7, 20.2] | 226.8 [126.0, 269.9] | 288.0 [219.5, 328.2] |
| A4 | chrome | chatgpt-conversation | 60 | 0 | 36.7 [34.1, 53.2] | 269.7 [110.5, 359.4] | 386.1 [260.3, 429.8] |
| A1 | chrome | claude-completion | 200 | 0 | 0.7 [0.7, 0.7] | 1.3 [1.1, 1.7] | 2.1 [1.6, 2.3] |
| A2 | chrome | claude-completion | 145 | 0 | 30.5 [30.0, 30.8] | 41.0 [39.5, 44.0] | 71.1 [41.7, 89.8] |
| A3 | chrome | claude-completion | 70 | 0 | 7.4 [7.0, 8.4] | 186.5 [51.7, 277.5] | 292.2 [181.9, 325.1] |
| A4 | chrome | claude-completion | 60 | 0 | 43.3 [35.0, 47.7] | 315.4 [92.5, 373.1] | 389.9 [228.4, 417.4] |
| A1 | edge | chatgpt-conversation | 200 | 0 | 0.7 [0.7, 0.8] | 1.1 [1.0, 2.0] | 2.3 [1.4, 3.5] |
| A2 | edge | chatgpt-conversation | 143 | 0 | 30.4 [30.0, 31.0] | 41.1 [39.0, 43.0] | 631.9 [42.1, 1061.0] |
| A3 | edge | chatgpt-conversation | 69 | 1 | 7.8 [7.3, 8.6] | 238.0 [141.0, 335.3] | 345.8 [237.9, 368.2] |
| A4 | edge | chatgpt-conversation | 60 | 0 | 43.5 [34.7, 55.0] | 247.5 [104.3, 311.7] | 333.2 [237.7, 368.4] |
| A1 | edge | claude-completion | 200 | 0 | 0.7 [0.7, 0.8] | 1.1 [1.0, 1.6] | 2.1 [1.3, 2.4] |
| A2 | edge | claude-completion | 145 | 0 | 30.0 [29.7, 30.3] | 40.6 [34.2, 41.3] | 43.2 [40.9, 45.2] |
| A3 | edge | claude-completion | 70 | 0 | 7.9 [7.3, 16.1] | 197.5 [40.7, 251.0] | 288.9 [161.5, 373.3] |
| A4 | edge | claude-completion | 60 | 0 | 34.6 [33.7, 46.8] | 181.6 [117.9, 260.2] | 275.8 [176.7, 301.4] |

### Sensitivity (b): the same, without the first timed send of every sub-block

The first send of each (block, interface) sub-block comes after more than 5 s without a send (probes, calibration, page open), so in A3 and A4 it pays the extension's streaming-health check (semantic-availability.js, HEALTH_CACHE_MS, a 5 s cache). The headline above keeps those sends.

| Arm | Browser | Interface | pairs | first sends excluded | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | chrome | chatgpt-conversation | 195 | 5 | 0.7 [0.6, 0.7] | 1.2 [1.0, 1.6] | 1.7 [1.5, 1.9] |
| A2 | chrome | chatgpt-conversation | 140 | 4 | 30.4 [30.1, 30.9] | 40.4 [38.5, 41.0] | 53.6 [40.8, 1546.6] |
| A3 | chrome | chatgpt-conversation | 70 | 0 | 8.8 [7.7, 20.2] | 226.8 [132.8, 269.9] | 288.0 [219.5, 328.2] |
| A4 | chrome | chatgpt-conversation | 60 | 0 | 36.7 [34.1, 53.2] | 269.7 [110.5, 359.4] | 386.1 [255.0, 429.8] |
| A1 | chrome | claude-completion | 195 | 5 | 0.7 [0.7, 0.7] | 1.1 [1.0, 1.3] | 1.4 [1.2, 1.6] |
| A2 | chrome | claude-completion | 142 | 3 | 30.4 [30.0, 30.8] | 41.0 [39.3, 44.3] | 72.3 [41.7, 89.8] |
| A3 | chrome | claude-completion | 66 | 4 | 7.3 [7.0, 8.0] | 146.9 [35.2, 194.9] | 198.7 [89.1, 205.9] |
| A4 | chrome | claude-completion | 58 | 2 | 42.8 [34.6, 45.1] | 165.9 [83.8, 318.6] | 327.8 [126.2, 346.5] |
| A1 | edge | chatgpt-conversation | 195 | 5 | 0.7 [0.7, 0.8] | 1.0 [0.9, 1.1] | 1.4 [1.1, 3.5] |
| A2 | edge | chatgpt-conversation | 140 | 3 | 30.3 [30.0, 30.8] | 41.1 [39.0, 43.2] | 662.2 [42.2, 1061.0] |
| A3 | edge | chatgpt-conversation | 69 | 1 | 7.8 [7.3, 8.6] | 238.0 [122.4, 335.3] | 345.8 [237.9, 368.2] |
| A4 | edge | chatgpt-conversation | 59 | 1 | 43.0 [34.7, 54.4] | 247.9 [109.6, 314.7] | 333.8 [237.8, 368.4] |
| A1 | edge | claude-completion | 195 | 5 | 0.7 [0.7, 0.8] | 1.0 [1.0, 1.1] | 1.2 [1.1, 1.6] |
| A2 | edge | claude-completion | 141 | 4 | 29.9 [29.7, 30.2] | 40.7 [34.1, 41.3] | 43.3 [40.9, 45.2] |
| A3 | edge | claude-completion | 68 | 2 | 7.8 [7.2, 13.4] | 145.2 [31.1, 231.8] | 233.6 [107.3, 237.1] |
| A4 | edge | claude-completion | 58 | 2 | 34.5 [33.7, 44.8] | 147.1 [94.5, 197.3] | 231.6 [136.9, 301.4] |

## Latency to the receiver (ms, page submit to receiver arrival)

Receiver latency in A2-A4 covers only the prompts that arm allowed, a different subset per arm, so plain arm-minus-A0 differences are not paired; the headline table restricts A0 to the same (repeat, prompt) ids.

| Arm | Browser | Interface | n | blocked | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] | excluded | skipped (not a prompt) | skipped (wrong input) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A0 | chrome | chatgpt-conversation | 200 | 0.000 | 0.8 [0.8, 0.9] | 1.1 [1.0, 1.2] | 1.3 [1.1, 1.4] | 0 | 0 | 0 |
| A1 | chrome | chatgpt-conversation | 200 | 0.000 | 1.5 [1.5, 1.6] | 2.3 [1.9, 2.6] | 2.9 [2.4, 3.9] | 0 | 0 | 0 |
| A2 | chrome | chatgpt-conversation | 144 | 0.258 | 31.3 [30.9, 31.8] | 41.6 [40.1, 46.4] | 55.6 [41.9, 1547.4] | 1 | 5 | 0 |
| A3 | chrome | chatgpt-conversation | 70 | 0.641 | 9.6 [8.7, 21.0] | 227.5 [122.2, 270.8] | 288.8 [217.2, 329.0] | 0 | 5 | 0 |
| A4 | chrome | chatgpt-conversation | 60 | 0.692 | 37.5 [35.1, 53.7] | 270.6 [108.9, 360.3] | 386.9 [255.8, 430.5] | 0 | 5 | 0 |
| A0 | chrome | claude-completion | 200 | 0.000 | 0.8 [0.8, 0.8] | 1.0 [1.0, 1.0] | 1.1 [1.0, 1.2] | 0 | 0 | 0 |
| A1 | chrome | claude-completion | 200 | 0.000 | 1.5 [1.5, 1.6] | 2.1 [1.8, 2.4] | 3.0 [2.4, 3.1] | 0 | 0 | 0 |
| A2 | chrome | claude-completion | 145 | 0.256 | 31.3 [30.8, 31.8] | 42.0 [40.3, 45.2] | 71.9 [42.6, 90.6] | 0 | 0 | 5 |
| A3 | chrome | claude-completion | 70 | 0.641 | 8.4 [7.8, 9.1] | 187.3 [52.5, 278.3] | 293.1 [182.8, 326.1] | 0 | 0 | 5 |
| A4 | chrome | claude-completion | 60 | 0.692 | 44.1 [35.8, 48.6] | 316.1 [93.4, 373.9] | 390.7 [231.5, 418.2] | 0 | 0 | 5 |
| A0 | edge | chatgpt-conversation | 200 | 0.000 | 1.0 [0.9, 1.0] | 1.2 [1.1, 1.4] | 1.4 [1.4, 1.6] | 0 | 0 | 0 |
| A1 | edge | chatgpt-conversation | 200 | 0.000 | 1.7 [1.7, 1.7] | 2.0 [1.9, 2.9] | 3.2 [2.7, 4.3] | 0 | 0 | 0 |
| A2 | edge | chatgpt-conversation | 143 | 0.259 | 31.5 [30.9, 31.9] | 42.1 [39.8, 43.8] | 632.8 [43.1, 1062.1] | 2 | 5 | 0 |
| A3 | edge | chatgpt-conversation | 70 | 0.641 | 8.9 [8.4, 9.6] | 238.9 [137.3, 336.3] | 346.5 [238.9, 369.2] | 0 | 5 | 0 |
| A4 | edge | chatgpt-conversation | 60 | 0.692 | 44.4 [35.6, 56.2] | 248.4 [103.3, 312.6] | 334.1 [237.9, 369.4] | 0 | 5 | 0 |
| A0 | edge | claude-completion | 200 | 0.000 | 1.0 [0.9, 1.0] | 1.2 [1.1, 1.2] | 1.4 [1.2, 1.6] | 0 | 0 | 0 |
| A1 | edge | claude-completion | 200 | 0.000 | 1.7 [1.7, 1.7] | 2.1 [1.9, 2.5] | 3.0 [2.2, 3.3] | 0 | 0 | 0 |
| A2 | edge | claude-completion | 145 | 0.256 | 30.9 [30.7, 31.2] | 41.6 [35.1, 42.3] | 44.2 [41.9, 46.0] | 0 | 0 | 5 |
| A3 | edge | claude-completion | 70 | 0.641 | 8.8 [8.4, 17.3] | 198.4 [40.0, 252.0] | 289.9 [180.1, 374.3] | 0 | 0 | 5 |
| A4 | edge | claude-completion | 60 | 0.692 | 35.6 [34.7, 48.1] | 182.5 [118.9, 261.2] | 276.8 [176.3, 302.3] | 0 | 0 | 5 |

## Latency to the block decision (ms, blocked sends only, never mixed with the table above)

| Arm | Browser | Interface | n | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |
| --- | --- | --- | --- | --- | --- | --- |
| A2 | chrome | chatgpt-conversation | 50 | 28.1 [27.8, 28.9] | 38.0 [31.5, 40.1] | 40.0 [34.8, 41.4] |
| A3 | chrome | chatgpt-conversation | 125 | 8.1 [7.7, 9.1] | 132.2 [83.8, 226.9] | 348.2 [170.5, 394.1] |
| A4 | chrome | chatgpt-conversation | 135 | 33.6 [32.2, 37.5] | 183.6 [80.2, 274.2] | 301.6 [219.7, 373.9] |
| A2 | chrome | claude-completion | 50 | 28.6 [28.4, 29.4] | 40.0 [36.2, 44.0] | 43.8 [38.9, 47.0] |
| A3 | chrome | claude-completion | 125 | 8.0 [7.7, 8.6] | 177.2 [43.9, 285.8] | 294.8 [210.9, 401.2] |
| A4 | chrome | claude-completion | 135 | 32.6 [32.0, 33.6] | 221.7 [108.5, 243.5] | 253.6 [228.3, 270.9] |
| A2 | edge | chatgpt-conversation | 50 | 28.8 [28.0, 29.4] | 37.4 [35.4, 38.5] | 38.5 [36.8, 39.2] |
| A3 | edge | chatgpt-conversation | 125 | 8.0 [7.8, 8.7] | 120.7 [41.4, 303.9] | 341.1 [169.7, 409.2] |
| A4 | edge | chatgpt-conversation | 135 | 33.1 [32.4, 34.8] | 215.7 [100.7, 250.5] | 305.9 [227.0, 316.6] |
| A2 | edge | claude-completion | 50 | 28.8 [28.2, 30.7] | 39.0 [37.5, 40.2] | 40.2 [38.3, 40.5] |
| A3 | edge | claude-completion | 125 | 7.9 [7.8, 9.0] | 226.1 [90.9, 291.9] | 326.0 [229.8, 341.4] |
| A4 | edge | claude-completion | 135 | 32.5 [32.0, 34.9] | 230.2 [146.0, 304.6] | 345.8 [246.5, 356.8] |

By prompt class (receiver latency p50 and p95, ms):

| Arm | Browser | Interface | Class | n | blocked | p50 | p95 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A0 | chrome | chatgpt-conversation | benign | 100 | 0.000 | 0.8 | 1.1 |
| A1 | chrome | chatgpt-conversation | benign | 100 | 0.000 | 1.5 | 1.9 |
| A2 | chrome | chatgpt-conversation | benign | 95 | 0.000 | 31.1 | 41.0 |
| A3 | chrome | chatgpt-conversation | benign | 50 | 0.474 | 10.3 | 228.8 |
| A4 | chrome | chatgpt-conversation | benign | 50 | 0.474 | 43.5 | 247.9 |
| A0 | chrome | chatgpt-conversation | sensitive | 100 | 0.000 | 0.8 | 1.1 |
| A1 | chrome | chatgpt-conversation | sensitive | 100 | 0.000 | 1.6 | 2.6 |
| A2 | chrome | chatgpt-conversation | sensitive | 49 | 0.505 | 32.1 | 42.1 |
| A3 | chrome | chatgpt-conversation | sensitive | 20 | 0.800 | 9.2 | 52.8 |
| A4 | chrome | chatgpt-conversation | sensitive | 10 | 0.900 | 33.5 | 351.9 |
| A0 | chrome | claude-completion | benign | 100 | 0.000 | 0.8 | 1.0 |
| A1 | chrome | claude-completion | benign | 100 | 0.000 | 1.5 | 2.1 |
| A2 | chrome | claude-completion | benign | 95 | 0.000 | 31.3 | 40.6 |
| A3 | chrome | claude-completion | benign | 50 | 0.474 | 8.1 | 187.3 |
| A4 | chrome | claude-completion | benign | 50 | 0.474 | 44.1 | 332.6 |
| A0 | chrome | claude-completion | sensitive | 100 | 0.000 | 0.8 | 1.0 |
| A1 | chrome | claude-completion | sensitive | 100 | 0.000 | 1.5 | 2.1 |
| A2 | chrome | claude-completion | sensitive | 50 | 0.500 | 31.2 | 42.6 |
| A3 | chrome | claude-completion | sensitive | 20 | 0.800 | 13.7 | 181.9 |
| A4 | chrome | claude-completion | sensitive | 10 | 0.900 | 44.6 | 87.8 |
| A0 | edge | chatgpt-conversation | benign | 100 | 0.000 | 1.0 | 1.4 |
| A1 | edge | chatgpt-conversation | benign | 100 | 0.000 | 1.7 | 2.0 |
| A2 | edge | chatgpt-conversation | benign | 94 | 0.000 | 31.4 | 42.7 |
| A3 | edge | chatgpt-conversation | benign | 50 | 0.474 | 8.9 | 250.7 |
| A4 | edge | chatgpt-conversation | benign | 50 | 0.474 | 43.4 | 219.8 |
| A0 | edge | chatgpt-conversation | sensitive | 100 | 0.000 | 1.0 | 1.2 |
| A1 | edge | chatgpt-conversation | sensitive | 100 | 0.000 | 1.7 | 2.0 |
| A2 | edge | chatgpt-conversation | sensitive | 49 | 0.505 | 31.7 | 41.8 |
| A3 | edge | chatgpt-conversation | sensitive | 20 | 0.800 | 8.8 | 87.2 |
| A4 | edge | chatgpt-conversation | sensitive | 10 | 0.900 | 50.4 | 285.9 |
| A0 | edge | claude-completion | benign | 100 | 0.000 | 1.0 | 1.1 |
| A1 | edge | claude-completion | benign | 100 | 0.000 | 1.7 | 2.2 |
| A2 | edge | claude-completion | benign | 95 | 0.000 | 30.8 | 40.8 |
| A3 | edge | claude-completion | benign | 50 | 0.474 | 9.0 | 198.4 |
| A4 | edge | claude-completion | benign | 50 | 0.474 | 35.4 | 178.3 |
| A0 | edge | claude-completion | sensitive | 100 | 0.000 | 1.0 | 1.2 |
| A1 | edge | claude-completion | sensitive | 100 | 0.000 | 1.7 | 2.0 |
| A2 | edge | claude-completion | sensitive | 50 | 0.500 | 31.6 | 41.6 |
| A3 | edge | claude-completion | sensitive | 20 | 0.800 | 8.6 | 59.5 |
| A4 | edge | claude-completion | sensitive | 10 | 0.900 | 46.8 | 200.9 |

## Secondary: receiver latency minus A0's whole receiver latency (unpaired, ms)

Receiver latency in A2-A4 covers only the prompts that arm allowed, a different subset per arm, so plain arm-minus-A0 differences are not paired; the headline table restricts A0 to the same (repeat, prompt) ids.

| Arm | Browser | Interface | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |
| --- | --- | --- | --- | --- | --- |
| A1 | chrome | chatgpt-conversation | 0.7 [0.7, 0.7] | 1.2 [0.8, 1.5] | 1.7 [1.1, 2.7] |
| A2 | chrome | chatgpt-conversation | 30.4 [30.1, 31.0] | 40.5 [38.7, 45.9] | 54.3 [40.6, 1546.1] |
| A3 | chrome | chatgpt-conversation | 8.7 [7.8, 20.3] | 226.4 [111.7, 269.7] | 287.6 [215.4, 327.8] |
| A4 | chrome | chatgpt-conversation | 36.7 [34.2, 53.4] | 269.5 [125.5, 376.6] | 385.6 [253.6, 429.4] |
| A1 | chrome | claude-completion | 0.7 [0.7, 0.7] | 1.1 [0.8, 1.4] | 1.9 [1.1, 2.1] |
| A2 | chrome | claude-completion | 30.4 [30.0, 30.9] | 41.0 [39.3, 44.2] | 70.8 [41.5, 89.6] |
| A3 | chrome | claude-completion | 7.6 [7.0, 8.4] | 186.3 [48.7, 277.3] | 292.1 [181.3, 325.1] |
| A4 | chrome | claude-completion | 43.3 [34.9, 48.9] | 315.1 [92.1, 382.2] | 389.6 [215.4, 417.2] |
| A1 | edge | chatgpt-conversation | 0.7 [0.7, 0.8] | 0.8 [0.6, 1.7] | 1.8 [0.8, 2.8] |
| A2 | edge | chatgpt-conversation | 30.5 [30.0, 31.0] | 40.8 [38.8, 42.6] | 631.3 [41.7, 1060.7] |
| A3 | edge | chatgpt-conversation | 7.9 [7.4, 8.7] | 237.7 [133.2, 335.1] | 345.1 [237.4, 367.8] |
| A4 | edge | chatgpt-conversation | 43.5 [34.6, 55.3] | 247.1 [98.9, 317.4] | 332.7 [237.0, 368.0] |
| A1 | edge | claude-completion | 0.7 [0.7, 0.8] | 0.9 [0.8, 1.4] | 1.6 [0.8, 2.1] |
| A2 | edge | claude-completion | 30.0 [29.7, 30.2] | 40.4 [33.9, 41.1] | 42.8 [40.5, 44.8] |
| A3 | edge | claude-completion | 7.9 [7.4, 16.3] | 197.3 [39.4, 250.8] | 288.5 [171.8, 373.0] |
| A4 | edge | claude-completion | 34.7 [33.6, 46.6] | 181.3 [119.9, 285.9] | 275.4 [176.2, 301.1] |

## CPU and memory (A0 and A1: browser tree only; A2-A4: browser plus runtime tree)

| Arm | Browser | n | CPU % mean | CPU % p95 | browser CPU % mean | runtime CPU % mean | RSS MB median | browser RSS MB median | runtime RSS MB median |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A0 | chrome | 400 | 1.9 | 12.7 | 1.9 | n/a | 600.9 | 600.9 | n/a |
| A1 | chrome | 400 | 2.0 | 12.7 | 2.0 | n/a | 657.8 | 657.8 | n/a |
| A2 | chrome | 400 | 13.9 | 30.3 | 3.3 | 10.6 | 1082.4 | 562.9 | 444.3 |
| A3 | chrome | 400 | 338.6 | 376.2 | 3.6 | 335.0 | 1092.8 | 563.7 | 523.4 |
| A4 | chrome | 400 | 237.7 | 350.4 | 3.6 | 234.2 | 1067.0 | 562.8 | 503.8 |
| A0 | edge | 400 | 1.8 | 12.6 | 1.8 | n/a | 605.8 | 605.8 | n/a |
| A1 | edge | 400 | 2.3 | 12.7 | 2.3 | n/a | 663.1 | 663.1 | n/a |
| A2 | edge | 400 | 13.4 | 30.9 | 3.0 | 10.4 | 1068.8 | 565.7 | 444.1 |
| A3 | edge | 400 | 337.2 | 379.3 | 3.7 | 333.5 | 1088.0 | 562.6 | 523.3 |
| A4 | edge | 400 | 235.5 | 351.5 | 2.8 | 232.6 | 1128.7 | 614.0 | 503.8 |

Clock calibration: 100 sub-blocks, largest drift 0.185 ms (limit 2 ms); python 3.13.2, clock resolution 1e-07 s.

## Post-run classification rule (added 7 Dec 2026 after the run, before any result was used)

- Rule: A request-arm row (A2-A4) whose error is exactly no_bridge_request is reclassified skipped_not_a_prompt only when the prompt text holds no Unicode letter or number (no [\p{L}\p{N}] character), the extension's own filter.
- Source: extension/src/prompt-interception.js, looksLikePrompt (lines 199-205): return /[\p{L}\p{N}]/u.test(trimmed)
- Reason: The extension's prompt filter returns false for such text, so on an interface that extracts the prompt through it no analysis request is sent and the prompt is forwarded by design. That is the product's behaviour, not a harness failure. Any other no_bridge_request stays an error.
- Affected rows: 30 (prompt ids: piimb:nemotron-pii:55a91c4c8a484f378e431c7592971753_s1)
- Excluded from: the analysis-latency statistics and the 2% excluded-row cap; counted separately per cell
- By arm, browser and interface:
  - A2|chrome|chatgpt-conversation: 5
  - A2|edge|chatgpt-conversation: 5
  - A3|chrome|chatgpt-conversation: 5
  - A3|edge|chatgpt-conversation: 5
  - A4|chrome|chatgpt-conversation: 5
  - A4|edge|chatgpt-conversation: 5

## Post-run classification rule 2 (added 7 Dec 2026 after the run, before any result was used)

- Rule: A request-arm row (A2-A4) whose tap entry analysed text with a sha256 that is neither the trimmed nor the untrimmed sha256 of the intended prompt in the mix is reclassified skipped_wrong_input. The tap entry is joined to the sample by an in-order alignment (layer list, action and text hash; see join_tap); hashes only are stored per sample (sample_extras).
- Reason: On claude-completion the extension's looksLikePrompt rejected the separator prompt, extractPrompt fell through to collectCandidates and analysed another request field, the fixture's timezone value (the 3 characters UTC). Latency and the BLOCK decision of that analysis say nothing about the intended prompt.
- Affected rows: 30 (prompt ids: piimb:nemotron-pii:55a91c4c8a484f378e431c7592971753_s1; distinct analysed sha256: 7e5f76c94a635c217e282f79db4fc7ee4bfd9b64044166714067602cc4be620c)
- Excluded from: the latency statistics, the blocked fractions and the 2% excluded-row cap; counted separately per cell. The check recomputes the classification from the stored hashes and --mix; the join itself is re-run when --tap is given.
- By arm, browser and interface:
  - A2|chrome|claude-completion: 5
  - A2|edge|claude-completion: 5
  - A3|chrome|claude-completion: 5
  - A3|edge|claude-completion: 5
  - A4|chrome|claude-completion: 5
  - A4|edge|claude-completion: 5

## Notes (findings; no number above was changed by them)

- Abort audit. run.log holds 84 ConnectionAbortedError tracebacks from the bridge tap (e2e_evasion.py _forward, writing the reply after the exchange was recorded). The tracebacks carry no timestamp, request path or send id, so they cannot be attributed to blocks, arms or sends for this run (84 over 50 blocks is 1.7 per block; browsers closing at the end of a block is a hypothesis, not a finding). From this run on the tap counts each aborted write with the host clock and client port, and every block record carries tap_aborts.
- The 3 no_bridge_response rows (A2, chatgpt-conversation: Chrome sample 0, Edge samples 2320 and 3600) are not connection aborts as far as the record shows: each aligns with a tap entry of HTTP 200 and gRPC status 14 (UNAVAILABLE) after about 2.0 s of bridge round trip, i.e. the runtime was not ready. Each is the first sample of a block that follows a supervisor restart (blocks 29 and 45 follow an A0 block; block 0 is the first block). The tap holds 10 gRPC-14 entries in all, 3 of them these samples and 7 warm-up sends. Whether any of the 84 aborts belongs to these rows cannot be determined.
- A3 and A4 receiver-latency tail. The tail is the extension's streaming-health check, which runs before analysis whenever the semantic layer is configured and is cached for 5 s (semantic-availability.js, HEALTH_CACHE_MS). It hits a sub-block's first send, which follows more than 5 s without a send (the quiet probe, the clock calibration and the page open), and any later send after the cache has expired. Receiver-latency medians of sub-block first sends against the other sends, from the data: A2: first sends 34.343 ms (n 14) against the other sends 31.156 ms (n 563); A3: first sends 251.985 ms (n 7) against the other sends 8.837 ms (n 273); A4: first sends 258.991 ms (n 5) against the other sends 43.353 ms (n 235). Share of the tail that is a sub-block's first send: A2: 2 of the 29 sends at or above p95 (41.879 ms); A3: 4 of the 14 sends at or above p95 (232.771 ms); A4: 3 of the 12 sends at or above p95 (256.917 ms); the rest of the tail is later sends after a cache expiry (most first sends are blocked and so have decision latency, not receiver latency). The tap records only AnalyzePrompt calls, so the health calls are not in bridge_tap.jsonl; a replay of the 5 s cache on the submit times flagged 13 of the 14 A3 and 11 of the 12 A4 sends at or above p95 as health-due. A second, smaller contributor is the cold first send after a runtime start (8 flagged sends: the 3 gRPC UNAVAILABLE failures of about 2.0 s and block decisions of 351, 91, 50 and 36 ms). Both are flagged per sample, kept in the headline, and left out of sensitivity tables (a) and (b). No number in this record was changed by this finding.
- Interface difference (finding for root, not a harness change; this note replaces an earlier wrong version). The separator prompt (piimb:nemotron-pii:55a91c4c8a484f378e431c7592971753_s1) is analysed on neither interface. On chatgpt-conversation the extension's looksLikePrompt filter rejects text without a letter or number, so no analysis request is sent and the prompt is forwarded unanalysed (skipped_not_a_prompt). On claude-completion looksLikePrompt rejects it too, extractPrompt falls through to collectCandidates, and the extension analyses another request field, the fixture's timezone value (3 characters, UTC): the tap holds 31 entries with one identical sha256 that matches no mix prompt (7e5f76c9...), 30 of them joined to samples (A2 ALLOW, A3 and A4 BLOCK, 10 each) and one belonging to no sample. Those 30 rows are skipped_wrong_input. The BLOCK of A3 and A4 is a decision about the 3-character value, not about the separator.

## Tap reconciliation (every analysis entry of the bridge tap accounted for)

- Tap entries: 2546 = 97 warm-up + 2370 joined to samples + 79 unmatched.
- Unmatched entries expected from discarded attempts: 79 (80 discarded samples in request arms, minus sends that made no analysis request; 140 discarded samples in all arms). Reconciliation holds: True.

## Pauses

- block 2 attempt 1: pre_subblock, system cpu 26.7% > 25%, 0 samples discarded
- block 2 attempt 2: during_subblock, gpu between sends: 16.0% > 15%, 60 samples discarded
- block 6 attempt 1: during_subblock, foreign workload: docker.exe(53604), 80 samples discarded
- block 20 attempt 0: pre_block, system cpu 27.3% > 25%, 0 samples discarded

Samples: 4000 (3 excluded from the latency statistics, 30 skipped as not a prompt, 30 skipped as wrong input; 8 first sends after a runtime start and 100 first sends of sub-blocks are flagged but kept).
Bootstrap: 2000 resamples, percentile cluster bootstrap over (repeat, prompt) clusters, 95 %, seeded per cell; quantiles by linear interpolation between order statistics. with a few hundred samples per cell p99 rests on the largest two or three values.

## Not established

- Latency of a real provider page, a real provider network path or a real provider response.
- Timing of human typing, composition or reading of the warning; the clock starts at the page's fetch call.
- A common clock offset between the browser clock and the receiver clock; the constant part cancels in the difference to arm A0, which is reported beside the raw values.
- Cost on machines other than the recorded host, or on a loaded host: every sample was taken idle.
- CPU and memory of the harness's own tap and receiver threads; they are in the harness process, not in the browser or runtime trees that are summed.
- The extra loopback hop through the recording tap in A2-A4 (extension to tap to bridge): the tap forwards first and records off the response path, but the hop itself is in the timed path of every request-sending arm.
- External load inside a sub-block is the sum over readable foreign processes; protected system processes are not attributed (they are listed in the interval record and are neither counted nor a failure).
- GPU load that is present only while a send is in flight: GPU is sampled between sends (every 5 s, 0.5 s after the previous send settled), because the semantic model uses the same GPU during a send.
- Residual blind spots of the external-load guard: interval-mean averaging of short bursts; processes that start and exit inside an interval; unreadable or anti-cheat-protected processes; user work inside vmmem.
- Receiver latency in A2-A4 covers only the prompts that arm allowed, a different subset per arm, so plain arm-minus-A0 differences are not paired; the headline table restricts A0 to the same (repeat, prompt) ids.
- Extraction differs between interfaces: chatgpt-conversation skips content-free text and forwards it unanalysed; claude-completion's fallback analyses another request field (the timezone value, UTC), which A3 and A4 BLOCK; the separator itself is analysed on neither interface. Such rows are reported as skipped, not as overhead.

## User actions

- Leave the machine idle during the timing window agreed with root.
- 13f-2 (attended, headed timing in the installed browser) is a separate user stage.
