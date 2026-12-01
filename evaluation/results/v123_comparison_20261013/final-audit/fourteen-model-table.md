Independent raw-record results. Context columns are joint correct; binary is correct/recall numerator/specificity numerator (denominators 502/264/238); hazard is action correct/41. Latency is successful per-replicate p50/p95 range in ms; peak is maximum lifetime process VmHWM across three replicas in MiB. Native CPU packages, batch/concurrency1, reused DEVELOPMENT only.

| Model | Status | C320 /320 | C64 /64 | Binary /recall/spec | Hazard /41 | p50 ms | p95 ms | Peak MiB | Errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| v1-efficient | original | 39 | 9 | 219/158/61 | 28 | 16.810-17.067 | 19.225-20.839 | 70.00 | 0 |
| v1-balanced | original | 63 | 10 | 229/169/60 | 27 | 26.300-31.188 | 29.904-39.219 | 73.81 | 0 |
| v1-quality | original | 43 | 8 | 238/190/48 | 27 | 37.754-40.345 | 44.381-48.804 | 79.39 | 0 |
| v2-original | original | 63 | 10 | 226/166/60 | 27 | 28.153-28.712 | 33.792-38.411 | 72.32 | 11 |
| v2-legacy-42 | updated | 40 | 2 | 200/70/130 | 30 | 29.424-29.959 | 35.657-35.823 | 73.82 | 11 |
| v2-legacy-43 | updated | 58 | 0 | 203/60/143 | 33 | 27.945-29.555 | 33.784-35.310 | 73.90 | 11 |
| v2-legacy-44 | updated | 26 | 5 | 213/69/144 | 32 | 27.890-28.072 | 31.972-37.095 | 73.70 | 11 |
| v2-window-42 | no_update | 63 | 10 | 226/166/60 | 27 | 27.048-27.064 | 32.131-35.417 | 72.42 | 11 |
| v2-window-43 | no_update | 63 | 10 | 226/166/60 | 27 | 26.919-27.042 | 31.023-40.518 | 72.77 | 11 |
| v2-window-44 | updated | 42 | 5 | 209/64/145 | 33 | 27.659-28.107 | 35.018-36.170 | 73.89 | 11 |
| v3-efficient | applied_guard_passed | 42 | 8 | 248/113/135 | 35 | 4.336-4.468 | 7.804-8.045 | 766.38 | 0 |
| v3-balanced | applied_guard_passed | 51 | 8 | 272/91/181 | 33 | 4.674-4.941 | 10.505-11.277 | 799.05 | 0 |
| v3-quality | raw_guard_rejected | 66 | 7 | 272/113/159 | 37 | 10.768-11.213 | 18.463-19.603 | 853.49 | 0 |
| v3-quality-original | original_control | 0 | 0 | 264/264/0 | 15 | 10.768-10.887 | 17.512-22.070 | 849.49 | 0 |
