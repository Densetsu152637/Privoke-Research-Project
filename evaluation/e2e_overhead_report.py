"""E2EOVH record builder and checker (Stage 13f-1).

    e2e_overhead_report.py build --samples S --meta M --out-dir paper/research --date 20261208 [--resamples 2000]
    e2e_overhead_report.py check --record paper/research/e2e-overhead-<date>.json [--md ...] [--against-meta FILE ...]

``build`` turns the harness outputs (``samples.jsonl`` and ``run_meta.json`` under
``evaluation/results/s13f/``) into the record: ``e2e-overhead-<date>.json`` holds the per-sample
rows (ids, timings and counts only, no prompt text) and every aggregate, and the Markdown is
rendered from that JSON alone. ``check`` re-derives every aggregate from the samples, re-renders
the Markdown and compares it, and fails on: any ``host_load_before`` above the guard thresholds (CPU 25 %,
GPU 15 %) or a foreign workload, overlapping host-lock intervals (inside the record, and against
the other studies' meta files given by ``--against-meta``), a smoke run, an arm assertion that the
samples contradict (A0 and A1 send no request; A2-A4 executed exactly their layers), prompt text
in a sample, or a header field that is missing (S13-G6).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import statistics
import sys
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import e2e_overhead as ovh  # noqa: E402

DATE_PREFIX = "e2e-overhead-"
QUANTILES = (("p50", 0.5), ("p95", 0.95), ("p99", 0.99))
CLASSES = ("all", "benign", "sensitive")
FORBIDDEN_SAMPLE_KEYS = {"text", "prompt", "prompt_text", "body"}
HEADER_FIELDS = ("schema", "study_id", "chain", "build", "host", "run_dates", "commands", "scope_label",
                 "not_established", "user_actions")
CHAIN = {"threat": "Protection that costs too much leads users to turn it off, a bypass driven by usability.",
         "defense": "Local inference and configurable layers.",
         "experiment": "Browser timing in five arms (A0 no extension, A1 all layers off, A2 regex+NER, A3 semantic only, "
                       "A4 full pipeline), single lane, idle host.",
         "metric": "p50, p95 and p99 latency from page submit to receiver arrival (or block decision), with bootstrap "
                   "intervals; CPU and memory of the browser and runtime process trees.",
         "evidence": "The E2EOVH record."}


# ---------------------------------------------------------------- post-run classification
RULE_DATE = "7 Dec 2026"
RULE_SOURCE = "extension/src/prompt-interception.js, looksLikePrompt (lines 199-205): return /[\\p{L}\\p{N}]/u.test(trimmed)"
SKIPPED = "skipped_not_a_prompt"
REQUEST_ARMS = tuple(a for a, c in ovh.ARMS.items() if c["request"])


def not_a_prompt(text: str) -> bool:
    """True when the text holds no Unicode letter or number: the extension's ``looksLikePrompt`` is then false and its
    page interceptor forwards the request without sending an analysis request. Python port of the ``u``-flag regex
    ``/[\\p{L}\\p{N}]/u`` (code points whose general category starts with L or N) applied to the trimmed text."""
    return not any(unicodedata.category(ch)[0] in "LN" for ch in text.strip())


def mix_flags(mix_rows: list[dict]) -> dict:
    return {row["id"]: not_a_prompt(row["text"]) for row in mix_rows}


def is_skipped(sample: dict, skip_ids: set) -> bool:
    """The post-run rule: a request-arm row whose only error is ``no_bridge_request`` for a prompt with no letter or number."""
    return sample["arm"] in REQUEST_ARMS and sample["error"] == "no_bridge_request" and sample["prompt_id"] in skip_ids


# ---------------------------------------------------------------- statistics
def percentile(values: list[float], q: float) -> float:
    return ovh._percentile(values, q)


def _rng(*parts: object) -> random.Random:
    return random.Random(int(hashlib.sha256(":".join(str(p) for p in parts).encode()).hexdigest()[:16], 16))


def quantiles(values: list[float]) -> dict:
    return {name: round(percentile(values, q), 3) for name, q in QUANTILES}


def clusters_of(rows: list[dict]) -> dict:
    """Latency values grouped by (repeat, prompt_id): the unit that the bootstrap resamples."""
    groups: dict = {}
    for s in rows:
        groups.setdefault((s["repeat"], s["prompt_id"]), []).append(s["latency_ms"])
    return groups


def _intervals(draws: dict) -> dict:
    return {name: [round(percentile(d, 0.025), 3), round(percentile(d, 0.975), 3)] for name, d in draws.items() if d}


def bootstrap(clusters: dict, key: str, resamples: int) -> dict:
    """Cluster bootstrap (resampling (repeat, prompt) clusters) 95 % intervals of p50, p95 and p99, seeded per cell."""
    rng = _rng("bootstrap", key)
    keys = sorted(clusters)
    draws = {name: [] for name, _ in QUANTILES}
    for _ in range(resamples):
        sample = [v for k in rng.choices(keys, k=len(keys)) for v in clusters[k]]
        for name, q in QUANTILES:
            draws[name].append(percentile(sample, q))
    return _intervals(draws)


def bootstrap_difference(clusters: dict, base: dict, key: str, resamples: int) -> dict:
    """Paired cluster bootstrap of a quantile difference: both arms are resampled with the same (repeat, prompt) draws."""
    rng = _rng("difference", key)
    keys = sorted(set(clusters) | set(base))
    draws = {name: [] for name, _ in QUANTILES}
    for _ in range(resamples):
        picked = rng.choices(keys, k=len(keys))
        a = [v for k in picked for v in clusters.get(k, ())]
        b = [v for k in picked for v in base.get(k, ())]
        if a and b:
            for name, q in QUANTILES:
                draws[name].append(percentile(a, q) - percentile(b, q))
    return _intervals(draws)


def usable(samples: list[dict]) -> list[dict]:
    return [s for s in samples if s["error"] is None and s["latency_ms"] is not None]


def select(samples: list[dict], **where) -> list[dict]:
    return [s for s in samples if all(s[k] == v for k, v in where.items())]


def kind_stats(rows: list[dict], key: str, resamples: int) -> dict | None:
    if not rows:
        return None
    values = [s["latency_ms"] for s in rows]
    return {"n": len(rows), **quantiles(values), "mean": round(statistics.fmean(values), 3),
            "ci95": bootstrap(clusters_of(rows), key, resamples)}


def latency_cell(samples: list[dict], key: str, resamples: int, skip_ids: set = frozenset()) -> dict:
    """Statistics per latency endpoint: submit-to-receiver and submit-to-decision are never mixed."""
    skipped = [s for s in samples if is_skipped(s, skip_ids)]
    samples = [s for s in samples if not is_skipped(s, skip_ids)]
    good = usable(samples)
    receiver = [s for s in good if s["latency_kind"] == "receiver"]
    decision = [s for s in good if s["latency_kind"] == "decision"]
    return {"n_samples": len(samples), "n_skipped_not_a_prompt": len(skipped), "n": len(good), "n_receiver": len(receiver), "n_decision": len(decision),
            "n_excluded": len(samples) - len(good),
            "blocked_fraction": round(len(decision) / len(good), 4) if good else None,
            "receiver": kind_stats(receiver, key + "|receiver", resamples),
            "decision": kind_stats(decision, key + "|decision", resamples)}


def resource_cell(samples: list[dict]) -> dict:
    out = {"n": len(samples)}
    for field in ("cpu_pct", "cpu_pct_browser", "cpu_pct_runtime", "rss_mb", "rss_mb_browser", "rss_mb_runtime"):
        values = [s[field] for s in samples if s[field] is not None]
        if values:
            out[field] = {"mean": round(statistics.fmean(values), 3), "median": round(statistics.median(values), 3),
                          "p95": round(percentile(values, 0.95), 3), "max": round(max(values), 3)}
    return out


def class_filter(samples: list[dict], klass: str) -> list[dict]:
    return samples if klass == "all" else select(samples, prompt_class=klass)


def compute_aggregates(samples: list[dict], resamples: int, skip_ids: set = frozenset()) -> dict:
    arms = [a for a in ovh.ARM_ORDER if any(s["arm"] == a for s in samples)]
    browsers = sorted({s["browser"] for s in samples})
    interfaces = sorted({s["interface"] for s in samples})
    cells, deltas, resources = [], [], []
    for browser in browsers:
        for interface in interfaces:
            for klass in CLASSES:
                base_rows = [s for s in usable(class_filter(select(samples, browser=browser, interface=interface, arm="A0"), klass))
                             if s["latency_kind"] == "receiver"]
                for arm in arms:
                    rows = class_filter(select(samples, browser=browser, interface=interface, arm=arm), klass)
                    if not rows:
                        continue
                    key = f"{arm}|{browser}|{interface}|{klass}"
                    cell = latency_cell(rows, key, resamples, skip_ids)
                    cells.append({"arm": arm, "browser": browser, "interface": interface, "prompt_class": klass, **cell})
                    mine = [s for s in usable(rows) if s["latency_kind"] == "receiver" and not is_skipped(s, skip_ids)]
                    if arm != "A0" and mine and base_rows:  # like with like: receiver latency against A0's receiver latency
                        a, b = clusters_of(mine), clusters_of(base_rows)
                        va, vb = [s["latency_ms"] for s in mine], [s["latency_ms"] for s in base_rows]
                        deltas.append({"arm": arm, "browser": browser, "interface": interface, "prompt_class": klass,
                                       "minus": "A0", "endpoint": "receiver",
                                       **{name: round(percentile(va, q) - percentile(vb, q), 3) for name, q in QUANTILES},
                                       "ci95": bootstrap_difference(a, b, key, resamples)})
        for arm in arms:
            rows = select(samples, browser=browser, arm=arm)
            if rows:
                resources.append({"arm": arm, "browser": browser, **resource_cell(rows)})
    blocks = {(s["arm"], s["browser"], s["interface"], s["repeat"]) for s in samples}
    return {"resamples": resamples, "quantile_method": "linear interpolation between order statistics",
            "interval": "percentile cluster bootstrap over (repeat, prompt) clusters, 95 %, seeded per cell",
            "p99_note": "with a few hundred samples per cell p99 rests on the largest two or three values",
            "latency": cells, "delta_to_a0": deltas, "resources": resources,
            "samples_total": len(samples),
            "samples_skipped_not_a_prompt": sum(1 for s in samples if is_skipped(s, skip_ids)),
            "samples_excluded": sum(1 for s in samples if (s["error"] or s["latency_ms"] is None) and not is_skipped(s, skip_ids)),
            "block_cells": len(blocks)}


# ---------------------------------------------------------------- record
def sessions_of(meta: dict) -> list[dict]:
    current = {k: meta.get(k) for k in ("started_utc", "finished_utc", "status", "lock", "seed", "commands", "pauses",
                                        "blocks_completed", "smoke")}
    return [dict(s, smoke=s.get("smoke", False)) for s in meta.get("previous_sessions", [])] + [current]


def build_record(samples: list[dict], meta: dict, date: str, resamples: int = ovh.BOOTSTRAP_RESAMPLES,
                 blocks: list[dict] | None = None, mix_rows: list[dict] | None = None, notes: dict | None = None) -> dict:
    sessions = sessions_of(meta)
    dates = sorted({(s.get("started_utc") or "")[:10].replace("-", "") for s in sessions if s.get("started_utc")})
    arms_run = [a for a in ovh.ARM_ORDER if any(s["arm"] == a for s in samples)]
    record = {
        "schema": ovh.SCHEMA, "study_id": f"{ovh.STUDY_PREFIX}-{date}", "chain": dict(CHAIN),
        "build": {"branch": meta.get("branch"), "sha": meta.get("revision"), "clean": not meta.get("worktree_dirty", True)},
        "host": meta.get("host"), "run_dates": dates, "commands": [c for s in sessions for c in (s.get("commands") or [])],
        "scope_label": "per arm: see arm_scope_labels",
        "arm_scope_labels": {a: ovh.ARMS[a]["scope_label"] for a in arms_run},
        "not_established": list(ovh.NOT_ESTABLISHED),
        "user_actions": ["Leave the machine idle during the timing window agreed with root.",
                         "13f-2 (attended, headed timing in the installed browser) is a separate user stage."],
        "arms": {a: {"label": ovh.ARMS[a]["label"], "layers": list(ovh.ARMS[a]["layers"]),
                     "layer_selection": ovh.ARMS[a]["layer_selection"]} for a in arms_run},
        "seed": meta.get("seed"), "repeats": meta.get("repeats"), "interfaces": meta.get("interfaces"),
        "browsers": meta.get("browsers"), "lane": meta.get("lane"), "cpu_cap": meta.get("cpu_cap"),
        "clock_note": meta.get("clock_note"), "cpu_pct_definition": meta.get("cpu_pct_definition"),
        "guard": meta.get("guard"), "stack": meta.get("stack"), "plan": meta.get("plan"), "clock": meta.get("clock"),
        "stack_containers": meta.get("stack_containers"),
        "calibrations": [{"block": b["block"], **c} for b in (blocks or []) for c in b.get("calibrations", [])],
        "intervals": [{"block": b["block"], **p} for b in (blocks or []) for p in b.get("probes", []) if p.get("phase") == "interval"],
        "prompt_mix": {"ids": meta.get("prompt_classes"), "sha256": meta.get("mix_sha256"), "note": "ids and classes only; the prompts stay under evaluation/results/s13f/"},
        "sessions": sessions, "pauses": [p for s in sessions for p in (s.get("pauses") or [])],
        "samples": samples,
    }
    flags = mix_flags(mix_rows) if mix_rows is not None else {}
    skip_ids = {i for i, flagged in flags.items() if flagged}
    record["prompt_mix"]["not_a_prompt"] = {i: flags[i] for i in sorted(flags)}
    skipped = [s for s in samples if is_skipped(s, skip_ids)]
    by_cell: dict = {}
    for s in skipped:
        k = f"{s['arm']}|{s['browser']}|{s['interface']}"
        by_cell[k] = by_cell.get(k, 0) + 1
    record["post_run_rule"] = {
        "heading": f"post-run classification rule (added {RULE_DATE} after the run, before any result was used)",
        "rule": f"A request-arm row (A2-A4) whose error is exactly no_bridge_request is reclassified {SKIPPED} only when the "
                "prompt text holds no Unicode letter or number (no [\\p{L}\\p{N}] character), the extension's own filter.",
        "source": RULE_SOURCE,
        "reason": "The extension's prompt filter returns false for such text, so on an interface that extracts the prompt through "
                  "it no analysis request is sent and the prompt is forwarded by design. That is the product's behaviour, "
                  "not a harness failure. Any other no_bridge_request stays an error.",
        "affected_rows": len(skipped), "affected_prompt_ids": sorted({s["prompt_id"] for s in skipped}),
        "affected_by_arm_browser_interface": dict(sorted(by_cell.items())),
        "excluded_from": "the analysis-latency statistics and the 2% excluded-row cap; counted separately per cell"}
    record["notes"] = list((notes or {}).get("notes", []))
    record["not_established"] += list((notes or {}).get("not_established_extra", []))
    record["tap_aborts"] = {"per_block": {str(b["block"]): len(b.get("tap_aborts", [])) for b in (blocks or [])},
                            "note": "recorded per block from this run on; the first 84 aborted writes of the run itself carried no timestamp"}
    record["aggregates"] = compute_aggregates(samples, resamples, skip_ids)
    return record


# ---------------------------------------------------------------- rendering
def _fmt(value, digits: int = 1) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def render_markdown(record: dict) -> str:
    agg = record["aggregates"]
    lines = [f"# {record['study_id']}: end-to-end runtime overhead", "",
             f"Scope: {record['scope_label']}", "", "## Header", ""]
    build = record["build"]
    lines += [f"- Build: branch {build['branch']}, sha {build['sha']}, clean {build['clean']}",
              f"- Run dates: {', '.join(record['run_dates'])}",
              f"- Seed of the randomised arm order: {record['seed']}; repeats per arm: {record['repeats']}; one lane",
              f"- Interfaces: {', '.join(record['interfaces'] or [])}",
              f"- Threat: {record['chain']['threat']}", f"- Defense: {record['chain']['defense']}",
              f"- Experiment: {record['chain']['experiment']}", f"- Metric: {record['chain']['metric']}",
              f"- Evidence: {record['chain']['evidence']}", f"- Clock: {record['clock_note']}",
              f"- CPU definition: {record['cpu_pct_definition']}",
              f"- Guard: CPU <= {record['guard']['cpu_max_pct']:.0f}%, GPU <= {record['guard']['gpu_max_pct']:.0f}%, "
              "no foreign Python, cargo or Docker workload", "", "## Arms", "",
              "| Arm | Configuration | Layers | Layer selection | Scope label |", "| --- | --- | --- | --- | --- |"]
    for arm, info in record["arms"].items():
        lines.append(f"| {arm} | {info['label']} | {', '.join(info['layers']) or 'none (no request)'} | "
                     f"{info['layer_selection']} | {record['arm_scope_labels'][arm]} |")
    lines += ["", "## Browsers", "", "| Browser | Platform | Status | Reason |", "| --- | --- | --- | --- |"]
    for entry in record["browsers"] or []:
        lines.append(f"| {entry.get('key')} | {entry.get('platform')} | {entry.get('status')} | {entry.get('reason', '')} |")
    lines += ["", "## Latency to the receiver (ms, page submit to receiver arrival)", "",
              "| Arm | Browser | Interface | n | blocked | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] | excluded | skipped (not a prompt) |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in agg["latency"]:
        if c["prompt_class"] != "all" or not c["receiver"]:
            continue
        st = c["receiver"]
        cells = " | ".join(f"{_fmt(st[q])} [{_fmt(st['ci95'][q][0])}, {_fmt(st['ci95'][q][1])}]" for q, _ in QUANTILES)
        lines.append(f"| {c['arm']} | {c['browser']} | {c['interface']} | {c['n_receiver']} | {_fmt(c['blocked_fraction'], 3)} | "
                     f"{cells} | {c['n_excluded']} | {c['n_skipped_not_a_prompt']} |")
    lines += ["", "## Latency to the block decision (ms, blocked sends only, never mixed with the table above)", "",
              "| Arm | Browser | Interface | n | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for c in agg["latency"]:
        if c["prompt_class"] != "all" or not c["decision"]:
            continue
        st = c["decision"]
        cells = " | ".join(f"{_fmt(st[q])} [{_fmt(st['ci95'][q][0])}, {_fmt(st['ci95'][q][1])}]" for q, _ in QUANTILES)
        lines.append(f"| {c['arm']} | {c['browser']} | {c['interface']} | {c['n_decision']} | {cells} |")
    lines += ["", "By prompt class (receiver latency p50 and p95, ms):", "",
              "| Arm | Browser | Interface | Class | n | blocked | p50 | p95 |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in agg["latency"]:
        if c["prompt_class"] != "all" and c["receiver"]:
            lines.append(f"| {c['arm']} | {c['browser']} | {c['interface']} | {c['prompt_class']} | {c['n_receiver']} | "
                         f"{_fmt(c['blocked_fraction'], 3)} | {_fmt(c['receiver']['p50'])} | {_fmt(c['receiver']['p95'])} |")
    lines += ["", "## Receiver latency minus A0 receiver latency (ms)", "",
              "| Arm | Browser | Interface | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |", "| --- | --- | --- | --- | --- | --- |"]
    for d in agg["delta_to_a0"]:
        if d["prompt_class"] == "all":
            cells = " | ".join(f"{_fmt(d[q])} [{_fmt(d['ci95'][q][0])}, {_fmt(d['ci95'][q][1])}]" if q in d["ci95"] else f"{_fmt(d[q])} [n/a]"
                               for q, _ in QUANTILES)
            lines.append(f"| {d['arm']} | {d['browser']} | {d['interface']} | {cells} |")
    lines += ["", "## CPU and memory (A0 and A1: browser tree only; A2-A4: browser plus runtime tree)", "",
              "| Arm | Browser | n | CPU % mean | CPU % p95 | browser CPU % mean | runtime CPU % mean | RSS MB median | browser RSS MB median | runtime RSS MB median |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r_ in agg["resources"]:
        get = lambda field, stat: _fmt((r_.get(field) or {}).get(stat))  # noqa: E731
        lines.append(f"| {r_['arm']} | {r_['browser']} | {r_['n']} | {get('cpu_pct', 'mean')} | {get('cpu_pct', 'p95')} | "
                     f"{get('cpu_pct_browser', 'mean')} | {get('cpu_pct_runtime', 'mean')} | {get('rss_mb', 'median')} | "
                     f"{get('rss_mb_browser', 'median')} | {get('rss_mb_runtime', 'median')} |")
    drifts = [abs(c["drift_ms"]) for c in record.get("calibrations", [])]
    lines += ["", f"Clock calibration: {len(drifts)} sub-blocks, largest drift {_fmt(max(drifts) if drifts else None, 3)} ms "
              f"(limit {ovh.MAX_CLOCK_DRIFT_MS:.0f} ms); python {(record.get('clock') or {}).get('python')}, "
              f"clock resolution {(record.get('clock') or {}).get('time_resolution_s')} s."]
    rule = record.get("post_run_rule")
    if rule:
        lines += ["", f"## {rule['heading'][0].upper()}{rule['heading'][1:]}", "", f"- Rule: {rule['rule']}", f"- Source: {rule['source']}",
                  f"- Reason: {rule['reason']}", f"- Affected rows: {rule['affected_rows']} (prompt ids: {', '.join(rule['affected_prompt_ids']) or 'none'})",
                  f"- Excluded from: {rule['excluded_from']}", "- By arm, browser and interface:"]
        lines += [f"  - {k}: {v}" for k, v in rule["affected_by_arm_browser_interface"].items()] or ["  - none"]
    if record.get("notes"):
        lines += ["", "## Notes (findings; no number above was changed by them)", ""] + [f"- {n}" for n in record["notes"]]
    lines += ["", "## Pauses", ""]
    lines += [f"- block {p['block']} attempt {p['attempt']}: {p['phase']}, {'; '.join(p['reasons'])}, "
              f"{p['discarded_samples']} samples discarded" for p in record["pauses"]] or ["- none"]
    lines += ["", f"Samples: {agg['samples_total']} ({agg['samples_excluded']} excluded from the latency statistics, "
              f"{agg['samples_skipped_not_a_prompt']} skipped as not a prompt).",
              f"Bootstrap: {agg['resamples']} resamples, {agg['interval']}; quantiles by {agg['quantile_method']}. {agg['p99_note']}.",
              "", "## Not established", ""] + [f"- {item}" for item in record["not_established"]]
    lines += ["", "## User actions", ""] + [f"- {item}" for item in record["user_actions"]]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- check
def _canonical(value):
    return json.loads(json.dumps(value, sort_keys=True))


def _instant(text: str | None) -> float | None:
    import calendar
    import time
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ")) if text else None


def interval_overlaps(intervals: list[tuple[str, float, float]]) -> list[str]:
    ordered = sorted(intervals, key=lambda x: x[1])
    return [f"{a[0]} overlaps {b[0]}" for a, b in zip(ordered, ordered[1:]) if b[1] < a[2]]


def check_record(record: dict, markdown: str | None = None, against_meta: list[dict] | None = None,
                 resamples: int | None = None, mix_rows: list[dict] | None = None) -> list[str]:
    problems: list[str] = []
    for field in HEADER_FIELDS:
        if field not in record or record[field] in (None, "", [], {}):
            problems.append(f"header field {field} is missing or empty")
    for field in ("branch", "sha", "clean"):
        if (record.get("build") or {}).get(field) is None:
            problems.append(f"build.{field} is missing")
    if record.get("schema") != ovh.SCHEMA:
        problems.append(f"schema {record.get('schema')!r} is not {ovh.SCHEMA}")
    samples = record.get("samples") or []
    if not samples:
        problems.append("the record holds no samples")
    sessions = record.get("sessions") or []
    gpu_present = (record.get("host") or {}).get("gpu_present") is not False
    if (record.get("guard") or {}).get("ignore_names") != []:
        problems.append("guard.ignore_names is not empty: the foreign-workload check was relaxed")
    if not sessions or sessions[-1].get("status") != "completed":
        problems.append(f"the last session's status is {sessions[-1].get('status') if sessions else None!r}, not 'completed'")
    if any(s.get("smoke") for s in sessions):
        problems.append("the record includes a smoke session")
    for index, sample in enumerate(samples):
        tag = f"sample {index}"
        if set(sample) != set(ovh.SAMPLE_FIELDS):
            problems.append(f"{tag}: fields differ from the sample shape")
            continue
        if FORBIDDEN_SAMPLE_KEYS & set(sample):
            problems.append(f"{tag}: carries prompt text")
        arm = sample["arm"]
        if arm not in ovh.ARMS:
            problems.append(f"{tag}: unknown arm {arm!r}")
            continue
        config = ovh.ARMS[arm]
        if sample["scope_label"] != config["scope_label"]:
            problems.append(f"{tag}: scope_label {sample['scope_label']!r} differs from arm {arm}")
        if sample["layer_selection"] != config["layer_selection"]:
            problems.append(f"{tag}: layer_selection {sample['layer_selection']!r} differs from arm {arm}")
        if not config["request"]:
            if sample["request_sent"] or sample["layers_executed"]:
                problems.append(f"{tag}: arm {arm} must send no request but request_sent/layers_executed say otherwise")
        elif sample["error"] is None:
            executed = [l for l in ovh.e2e.LAYER_ORDER if l in sample["layers_executed"]]  # JSON key order is not meaningful
            if not sample["request_sent"] or executed != list(config["layers"]) or len(sample["layers_executed"]) != len(executed):
                problems.append(f"{tag}: arm {arm} executed {executed}, expected {list(config['layers'])}")
        load = sample["host_load_before"]
        if not isinstance(load, dict) or load.get("cpu_pct") is None:
            problems.append(f"{tag}: host_load_before is missing")
        else:
            if load.get("enforced") is not True:
                problems.append(f"{tag}: host_load_before was not enforced")
            if load["cpu_pct"] > ovh.GUARD_CPU_MAX:
                problems.append(f"{tag}: host_load_before cpu {load['cpu_pct']}% > {ovh.GUARD_CPU_MAX:.0f}%")
            if load.get("docker_checked") is not True:
                problems.append(f"{tag}: host_load_before did not check Docker (docker_checked is not true)")
            if gpu_present and load.get("gpu_checked") is not True:
                problems.append(f"{tag}: the host has a GPU but host_load_before has gpu_checked false")
            if load.get("gpu_checked") and load.get("gpu_pct") is not None and load["gpu_pct"] > ovh.GUARD_GPU_MAX:
                problems.append(f"{tag}: host_load_before gpu {load['gpu_pct']}% > {ovh.GUARD_GPU_MAX:.0f}%")
            if load.get("foreign_workloads"):
                problems.append(f"{tag}: host_load_before records a foreign workload")
    flags = (record.get("prompt_mix") or {}).get("not_a_prompt") or {}
    skip_ids = {i for i, flagged in flags.items() if flagged}
    if mix_rows is not None:
        if mix_flags(mix_rows) != flags:
            problems.append("prompt_mix.not_a_prompt differs from the flags recomputed from the mix file")
    elif skip_ids:
        problems.append("the record reclassifies rows as not a prompt; pass --mix so the flags can be verified")
    rule = record.get("post_run_rule")
    if skip_ids and not rule:
        problems.append("rows are reclassified but the record has no post-run rule section")
    if rule and rule.get("affected_rows") != sum(1 for s in samples if is_skipped(s, skip_ids)):
        problems.append("post_run_rule.affected_rows differs from the samples")
    problems += check_coverage(record, samples, skip_ids)
    problems = _dedupe_numbered(problems)

    intervals = []
    for index, session in enumerate(sessions):
        lock = session.get("lock") or {}
        start, end = _instant(lock.get("acquired_utc")), _instant(lock.get("released_utc"))
        if start is None or end is None:
            problems.append(f"session {index}: lock interval is missing or open")
        else:
            intervals.append((f"session {index} lock", start, end))
    for index, other in enumerate(against_meta or []):
        lock = other.get("lock") or {}
        start = _instant(lock.get("acquired_utc") or other.get("started_utc"))
        end = _instant(lock.get("released_utc") or other.get("finished_utc"))
        if start is not None and end is not None:
            intervals.append((f"other meta {index} ({other.get('stage', 'unknown')})", start, end))
    problems += [f"lock intervals overlap: {x}" for x in interval_overlaps(intervals)]

    expected = _canonical(compute_aggregates(samples, resamples or record["aggregates"]["resamples"], skip_ids)) if samples else None
    if expected is not None and _canonical(record.get("aggregates")) != expected:
        problems.append("aggregates differ from the values re-derived from the samples")
    if markdown is not None and markdown != render_markdown(record):
        problems.append("the Markdown differs from the rendering of the JSON")
    return problems


def check_coverage(record: dict, samples: list[dict], skip_ids: set = frozenset()) -> list[str]:
    """Per-cell counts equal the plan, excluded rows stay under the cap, and every sub-block has a clock calibration."""
    problems = []
    plan, prompts = record.get("plan") or [], list((record.get("prompt_mix") or {}).get("ids") or {})
    interfaces = record.get("interfaces") or []
    counts: dict = {}
    for s in samples:
        counts[(s["arm"], s["browser"], s["interface"], s["repeat"])] = counts.get((s["arm"], s["browser"], s["interface"], s["repeat"]), 0) + 1
    expected = {(b["arm"], b["browser"], i, b["repeat"]): len(prompts) for b in plan for i in interfaces}
    if not plan or not prompts or not interfaces:
        problems.append("the record has no plan, prompt ids or interfaces to count against")
    elif counts != expected:
        short = sorted(k for k in expected if counts.get(k, 0) != expected[k])[:3]
        extra = sorted(k for k in counts if k not in expected)[:3]
        problems.append(f"per-cell sample counts differ from the plan (first differing {short}, unplanned {extra})")
    cells: dict = {}
    for s in samples:
        n, bad = cells.get((s["arm"], s["browser"], s["interface"]), (0, 0))
        cells[(s["arm"], s["browser"], s["interface"])] = (n + 1, bad + (1 if (s["error"] or s["latency_ms"] is None)
                                                                          and not is_skipped(s, skip_ids) else 0))
    for cell, (n, bad) in sorted(cells.items()):
        if bad / n > ovh.MAX_EXCLUDED_FRACTION:
            problems.append(f"cell {cell}: {bad}/{n} excluded rows exceed {ovh.MAX_EXCLUDED_FRACTION:.0%}")
    calibrations = record.get("calibrations") or []
    for c in calibrations:
        if abs(c["drift_ms"]) > ovh.MAX_CLOCK_DRIFT_MS:
            problems.append(f"block {c['block']} {c['interface']}: clock drift {c['drift_ms']} ms exceeds {ovh.MAX_CLOCK_DRIFT_MS:.0f} ms")
    for iv in record.get("intervals") or []:
        if iv.get("enforced") is not True:
            continue
        if iv.get("external_cpu_estimate") not in ("exact", "foreign_sum"):
            problems.append(f"block {iv['block']} {iv.get('interface')}: external load estimate {iv.get('external_cpu_estimate')!r} "
                            "is not 'foreign_sum'")
        elif iv.get("cpu_external_pct") is None or iv["cpu_external_pct"] > ovh.GUARD_CPU_MAX:
            problems.append(f"block {iv['block']} {iv.get('interface')}: external load {iv.get('cpu_external_pct')}% "
                            f"exceeds {ovh.GUARD_CPU_MAX:.0f}%")
    have = {(c["block"], c["interface"]) for c in calibrations}
    need = {(s["block"], s["interface"]) for s in samples}
    if need - have:
        problems.append(f"{len(need - have)} sub-blocks have no clock calibration")
    if not (record.get("clock") or {}).get("python") or (record.get("clock") or {}).get("time_resolution_s") is None:
        problems.append("the record lacks the Python version or the clock resolution")
    return problems


def _dedupe_numbered(problems: list[str]) -> list[str]:
    """Keep every problem but collapse runaway lists (one line per kind after the first five)."""
    seen: dict[str, int] = {}
    out = []
    for text in problems:
        kind = text.split(":", 1)[-1].strip()[:40]
        seen[kind] = seen.get(kind, 0) + 1
        if seen[kind] <= 5:
            out.append(text)
    out += [f"... and {n - 5} more of kind {k!r}" for k, n in seen.items() if n > 5]
    return out


# ---------------------------------------------------------------- CLI
def e2e_rows(path) -> list[dict]:
    return ovh.load_mix(Path(path))


def cmd_build(args) -> int:
    samples = [json.loads(l) for l in Path(args.samples).read_text(encoding="utf-8").splitlines() if l.strip()]
    meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
    out = Path(args.out_dir)
    json_path, md_path = out / f"{DATE_PREFIX}{args.date}.json", out / f"{DATE_PREFIX}{args.date}.md"
    if json_path.exists() or md_path.exists():
        raise ovh.OverheadError(f"{json_path.name} exists; records are only added, never edited")
    blocks_path = Path(args.blocks) if args.blocks else Path(args.samples).with_name("blocks.jsonl")
    blocks = [json.loads(l) for l in blocks_path.read_text(encoding="utf-8").splitlines() if l.strip()] if blocks_path.is_file() else []
    mix_rows = e2e_rows(args.mix) if args.mix else None
    if mix_rows is not None and meta.get("mix_sha256") and hashlib.sha256(Path(args.mix).read_bytes()).hexdigest() != meta["mix_sha256"]:
        raise ovh.OverheadError("--mix is not the mix file the run used (sha256 differs from run_meta.mix_sha256)")
    notes = json.loads(Path(args.notes).read_text(encoding="utf-8")) if args.notes else None
    record = build_record(samples, meta, args.date, args.resamples, blocks, mix_rows, notes)
    problems = check_record(record, against_meta=[], resamples=args.resamples, mix_rows=mix_rows)
    out.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(record, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    md_path.write_text(render_markdown(record), encoding="utf-8", newline="\n")
    for text in problems:
        print(f"check: {text}", file=sys.stderr)
    print(f"wrote {json_path} and {md_path}")
    return 1 if problems else 0


def cmd_check(args) -> int:
    json_path = Path(args.record)
    record = json.loads(json_path.read_text(encoding="utf-8"))
    md_path = Path(args.md) if args.md else json_path.with_suffix(".md")
    markdown = md_path.read_text(encoding="utf-8") if md_path.is_file() else None
    if markdown is None:
        print(f"check: {md_path} is missing", file=sys.stderr)
    against = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.against_meta]
    mix_rows = e2e_rows(args.mix) if args.mix else None
    problems = check_record(record, markdown, against, mix_rows=mix_rows)
    if markdown is None:
        problems.append("the Markdown file is missing")
    for text in problems:
        print(f"FAIL: {text}", file=sys.stderr)
    print("PASS" if not problems else f"FAIL ({len(problems)} problems)")
    return 0 if not problems else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--samples", required=True)
    b.add_argument("--meta", required=True)
    b.add_argument("--mix", default=None, help="the run's prompt mix (read for the not-a-prompt flags; no text is stored)")
    b.add_argument("--notes", default=None, help="JSON {notes: [...], not_established_extra: [...]} to record")
    b.add_argument("--blocks", default=None, help="blocks.jsonl with the clock calibrations (default beside the samples)")
    b.add_argument("--out-dir", required=True)
    b.add_argument("--date", required=True)
    b.add_argument("--resamples", type=int, default=ovh.BOOTSTRAP_RESAMPLES)
    b.set_defaults(fn=cmd_build)
    c = sub.add_parser("check")
    c.add_argument("--record", required=True)
    c.add_argument("--md", default=None)
    c.add_argument("--mix", default=None, help="the run's prompt mix, to verify the not-a-prompt flags")
    c.add_argument("--against-meta", action="append", default=[], help="another study's run_meta.json (lock or started/finished interval)")
    c.set_defaults(fn=cmd_check)
    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except ovh.OverheadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
