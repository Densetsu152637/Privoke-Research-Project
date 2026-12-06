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


# ---------------------------------------------------------------- statistics
def percentile(values: list[float], q: float) -> float:
    return ovh._percentile(values, q)


def _rng(*parts: object) -> random.Random:
    return random.Random(int(hashlib.sha256(":".join(str(p) for p in parts).encode()).hexdigest()[:16], 16))


def quantiles(values: list[float]) -> dict:
    return {name: round(percentile(values, q), 3) for name, q in QUANTILES}


def bootstrap(values: list[float], key: str, resamples: int) -> dict:
    """Percentile bootstrap 95 % intervals of p50, p95 and p99 (seeded from the cell key)."""
    rng = _rng("bootstrap", key)
    draws = {name: [] for name, _ in QUANTILES}
    for _ in range(resamples):
        sample = rng.choices(values, k=len(values))
        for name, q in QUANTILES:
            draws[name].append(percentile(sample, q))
    return {name: [round(percentile(d, 0.025), 3), round(percentile(d, 0.975), 3)] for name, d in draws.items()}


def bootstrap_difference(values: list[float], base: list[float], key: str, resamples: int) -> dict:
    rng = _rng("difference", key)
    draws = {name: [] for name, _ in QUANTILES}
    for _ in range(resamples):
        a, b = rng.choices(values, k=len(values)), rng.choices(base, k=len(base))
        for name, q in QUANTILES:
            draws[name].append(percentile(a, q) - percentile(b, q))
    return {name: [round(percentile(d, 0.025), 3), round(percentile(d, 0.975), 3)] for name, d in draws.items()}


def usable(samples: list[dict]) -> list[dict]:
    return [s for s in samples if s["error"] is None and s["latency_ms"] is not None]


def select(samples: list[dict], **where) -> list[dict]:
    return [s for s in samples if all(s[k] == v for k, v in where.items())]


def latency_cell(samples: list[dict], key: str, resamples: int) -> dict:
    good = usable(samples)
    cell = {"n_samples": len(samples), "n": len(good), "n_receiver": sum(1 for s in good if s["latency_kind"] == "receiver"),
            "n_decision": sum(1 for s in good if s["latency_kind"] == "decision"), "n_excluded": len(samples) - len(good)}
    if good:
        values = [s["latency_ms"] for s in good]
        cell.update(quantiles(values))
        cell["mean"] = round(statistics.fmean(values), 3)
        cell["ci95"] = bootstrap(values, key, resamples)
    return cell


def resource_cell(samples: list[dict]) -> dict:
    out = {"n": len(samples)}
    for field in ("cpu_pct", "cpu_pct_runtime", "rss_mb", "rss_mb_runtime"):
        values = [s[field] for s in samples if s[field] is not None]
        if values:
            out[field] = {"mean": round(statistics.fmean(values), 3), "median": round(statistics.median(values), 3),
                          "p95": round(percentile(values, 0.95), 3), "max": round(max(values), 3)}
    return out


def class_filter(samples: list[dict], klass: str) -> list[dict]:
    return samples if klass == "all" else select(samples, prompt_class=klass)


def compute_aggregates(samples: list[dict], resamples: int) -> dict:
    arms = [a for a in ovh.ARM_ORDER if any(s["arm"] == a for s in samples)]
    browsers = sorted({s["browser"] for s in samples})
    interfaces = sorted({s["interface"] for s in samples})
    cells, deltas, resources = [], [], []
    for browser in browsers:
        for interface in interfaces:
            for klass in CLASSES:
                base_rows = usable(class_filter(select(samples, browser=browser, interface=interface, arm="A0"), klass))
                for arm in arms:
                    rows = class_filter(select(samples, browser=browser, interface=interface, arm=arm), klass)
                    if not rows:
                        continue
                    cell = latency_cell(rows, f"{arm}|{browser}|{interface}|{klass}", resamples)
                    cells.append({"arm": arm, "browser": browser, "interface": interface, "prompt_class": klass, **cell})
                    values = [s["latency_ms"] for s in usable(rows)]
                    if arm != "A0" and values and base_rows:
                        base = [s["latency_ms"] for s in base_rows]
                        diff = {name: round(percentile(values, q) - percentile(base, q), 3) for name, q in QUANTILES}
                        deltas.append({"arm": arm, "browser": browser, "interface": interface, "prompt_class": klass,
                                       "minus": "A0", **diff,
                                       "ci95": bootstrap_difference(values, base, f"{arm}|{browser}|{interface}|{klass}",
                                                                    resamples)})
        for arm in arms:
            rows = select(samples, browser=browser, arm=arm)
            if rows:
                resources.append({"arm": arm, "browser": browser, **resource_cell(rows)})
    expected_per_cell = {}
    for s in samples:
        expected_per_cell.setdefault((s["arm"], s["browser"], s["interface"], s["repeat"]), set()).add(s["prompt_id"])
    return {"resamples": resamples, "quantile_method": "linear interpolation between order statistics",
            "interval": "percentile bootstrap, 95 %, seeded per cell",
            "p99_note": "with a few hundred samples per cell p99 rests on the largest two or three values",
            "latency": cells, "delta_to_a0": deltas, "resources": resources,
            "samples_total": len(samples), "samples_excluded": sum(1 for s in samples if s["error"] or s["latency_ms"] is None),
            "block_cells": len(expected_per_cell)}


# ---------------------------------------------------------------- record
def sessions_of(meta: dict) -> list[dict]:
    current = {k: meta.get(k) for k in ("started_utc", "finished_utc", "status", "lock", "seed", "commands", "pauses",
                                        "blocks_completed", "smoke")}
    return [dict(s, smoke=s.get("smoke", False)) for s in meta.get("previous_sessions", [])] + [current]


def build_record(samples: list[dict], meta: dict, date: str, resamples: int = ovh.BOOTSTRAP_RESAMPLES) -> dict:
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
        "arms": {a: {"label": ovh.ARMS[a]["label"], "layers": list(ovh.ARMS[a]["layers"])} for a in arms_run},
        "seed": meta.get("seed"), "repeats": meta.get("repeats"), "interfaces": meta.get("interfaces"),
        "browsers": meta.get("browsers"), "lane": meta.get("lane"), "cpu_cap": meta.get("cpu_cap"),
        "clock_note": meta.get("clock_note"), "cpu_pct_definition": meta.get("cpu_pct_definition"),
        "guard": meta.get("guard"), "stack": meta.get("stack"),
        "prompt_mix": {"ids": meta.get("prompt_classes"), "note": "ids and classes only; the prompts stay under evaluation/results/s13f/"},
        "sessions": sessions, "pauses": [p for s in sessions for p in (s.get("pauses") or [])],
        "samples": samples,
    }
    record["aggregates"] = compute_aggregates(samples, resamples)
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
              "| Arm | Configuration | Layers | Scope label |", "| --- | --- | --- | --- |"]
    for arm, info in record["arms"].items():
        lines.append(f"| {arm} | {info['label']} | {', '.join(info['layers']) or 'none (no request)'} | "
                     f"{record['arm_scope_labels'][arm]} |")
    lines += ["", "## Browsers", "", "| Browser | Platform | Status | Reason |", "| --- | --- | --- | --- |"]
    for entry in record["browsers"] or []:
        lines.append(f"| {entry.get('key')} | {entry.get('platform')} | {entry.get('status')} | {entry.get('reason', '')} |")
    lines += ["", "## Latency (ms, page submit to receiver arrival or block decision)", "",
              "| Arm | Browser | Interface | Class | n | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] | excluded |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in agg["latency"]:
        if c["prompt_class"] != "all" or not c["n"]:
            continue
        cells = " | ".join(f"{_fmt(c[q])} [{_fmt(c['ci95'][q][0])}, {_fmt(c['ci95'][q][1])}]" for q, _ in QUANTILES)
        lines.append(f"| {c['arm']} | {c['browser']} | {c['interface']} | all | {c['n']} | {cells} | {c['n_excluded']} |")
    lines += ["", "By prompt class (p50 and p95, ms):", "", "| Arm | Browser | Interface | Class | n | p50 | p95 |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for c in agg["latency"]:
        if c["prompt_class"] != "all" and c["n"]:
            lines.append(f"| {c['arm']} | {c['browser']} | {c['interface']} | {c['prompt_class']} | {c['n']} | "
                         f"{_fmt(c['p50'])} | {_fmt(c['p95'])} |")
    lines += ["", "## Difference to A0 (ms)", "", "| Arm | Browser | Interface | Class | p50 [95% CI] | p95 [95% CI] | p99 [95% CI] |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for d in agg["delta_to_a0"]:
        if d["prompt_class"] == "all":
            cells = " | ".join(f"{_fmt(d[q])} [{_fmt(d['ci95'][q][0])}, {_fmt(d['ci95'][q][1])}]" for q, _ in QUANTILES)
            lines.append(f"| {d['arm']} | {d['browser']} | {d['interface']} | all | {cells} |")
    lines += ["", "## CPU and memory (browser tree plus runtime tree)", "",
              "| Arm | Browser | n | CPU % mean | CPU % p95 | runtime CPU % mean | RSS MB median | runtime RSS MB median |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in agg["resources"]:
        get = lambda field, stat: _fmt((r.get(field) or {}).get(stat))  # noqa: E731
        lines.append(f"| {r['arm']} | {r['browser']} | {r['n']} | {get('cpu_pct', 'mean')} | {get('cpu_pct', 'p95')} | "
                     f"{get('cpu_pct_runtime', 'mean')} | {get('rss_mb', 'median')} | {get('rss_mb_runtime', 'median')} |")
    lines += ["", "## Pauses", ""]
    lines += [f"- block {p['block']} attempt {p['attempt']}: {p['phase']}, {'; '.join(p['reasons'])}, "
              f"{p['discarded_samples']} samples discarded" for p in record["pauses"]] or ["- none"]
    lines += ["", f"Samples: {agg['samples_total']} ({agg['samples_excluded']} excluded from the latency statistics).",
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
                 resamples: int | None = None) -> list[str]:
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
            if load.get("gpu_checked") and load.get("gpu_pct") is not None and load["gpu_pct"] > ovh.GUARD_GPU_MAX:
                problems.append(f"{tag}: host_load_before gpu {load['gpu_pct']}% > {ovh.GUARD_GPU_MAX:.0f}%")
            if load.get("foreign_workloads"):
                problems.append(f"{tag}: host_load_before records a foreign workload")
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

    expected = _canonical(compute_aggregates(samples, resamples or record["aggregates"]["resamples"])) if samples else None
    if expected is not None and _canonical(record.get("aggregates")) != expected:
        problems.append("aggregates differ from the values re-derived from the samples")
    if markdown is not None and markdown != render_markdown(record):
        problems.append("the Markdown differs from the rendering of the JSON")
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
def cmd_build(args) -> int:
    samples = [json.loads(l) for l in Path(args.samples).read_text(encoding="utf-8").splitlines() if l.strip()]
    meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
    out = Path(args.out_dir)
    json_path, md_path = out / f"{DATE_PREFIX}{args.date}.json", out / f"{DATE_PREFIX}{args.date}.md"
    if json_path.exists() or md_path.exists():
        raise ovh.OverheadError(f"{json_path.name} exists; records are only added, never edited")
    record = build_record(samples, meta, args.date, args.resamples)
    problems = check_record(record, against_meta=[], resamples=args.resamples)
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
    problems = check_record(record, markdown, against)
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
    b.add_argument("--out-dir", required=True)
    b.add_argument("--date", required=True)
    b.add_argument("--resamples", type=int, default=ovh.BOOTSTRAP_RESAMPLES)
    b.set_defaults(fn=cmd_build)
    c = sub.add_parser("check")
    c.add_argument("--record", required=True)
    c.add_argument("--md", default=None)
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
