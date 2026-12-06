#!/usr/bin/env python
"""Build and re-derive the Stage 13e LAYERABL record (standard library only).

  build --rows-dir <results/s13e> --freeze-dir docs/research/s13a --arms-dir <13a arm_*.json dir> --date YYYYMMDD
        [--out-dir paper/research] [--branch B] [--host H] [--command CMD ...] [--n-boot 1000]
        Writes layer-ablation-<date>.{json,md} from the per-item rows of layer_ablation.py (rows_<config>.jsonl and
        run.json, which must say complete) and the frozen 13a labels. The 13a ``product`` arm is the reference:
        the record stores its predictions and how many of them the ``full`` configuration reproduces.
  --check <record.json> --arms-dir <13a arm_*.json dir>
        Re-derives every aggregate, Wilson and cluster-bootstrap interval, McNemar test and the 13a agreement from
        the rows stored in the record and the committed label files, re-renders the Markdown, and exits non-zero on
        any difference or any broken rule (layer lists, executed layers, scope label, hashes).

Scope label: ``product pipeline (in-process)``. The ``semantic`` configuration here is a detector ablation and is not
LLM-only evidence. Each configuration's aggregates have the same form as the 13a arm metrics (score_privoke.arm_report);
each non-``full`` configuration is compared with ``full`` by an exact McNemar test on the binary predicted-positive
outcome (WARN or BLOCK), reported unadjusted: six tests, no multiplicity correction applied.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "annotation"))
import annotation_schema as schema  # noqa: E402
import human_eval_report as hev  # noqa: E402
import layer_ablation as la  # noqa: E402
import score_privoke as sp  # noqa: E402

RECORD_SCHEMA = "privoke-s13e-v1"
N_BOOT = 1000
LAYER_STATUS_ACTIONS = {"DETECTED", "NONE", "SKIPPED"}
REQUIRED_HEADER = ["schema", "study_id", "chain", "build", "host", "run_dates", "commands", "scope_label",
                   "not_established", "user_actions"]
NOT_ESTABLISHED = [
    "That the semantic configuration measures the LLM layer alone: it ran inside the in-process product client and is "
    "not LLM-only evidence; the LLM-only arm is the separate 13a record.",
    "Any claim about prompts outside the 13a quota design, other languages, or a deployed extension.",
    "Causal attribution of a configuration's difference to a single layer beyond these seven configurations; the "
    "McNemar p-values are unadjusted for six comparisons.",
]


# ---------------------------------------------------------------- derivation (shared by build and --check)
def validate_rows(config, rows, item_ids):
    """Problems in one configuration's rows; an empty list means the rows may be scored."""
    problems = []
    layers = la.CONFIGS[config]
    names = [sp.LAYER_NAMES[v] for v in layers]
    if not all(isinstance(r, dict) for r in rows):
        return [f"{config}: a row is not an object"]
    seen = [r.get("item_id") for r in rows]
    if len(set(seen)) != len(seen):
        problems.append(f"{config}: duplicate item ids")
    if set(seen) != set(item_ids):
        problems.append(f"{config}: item ids differ from the reference items")
    for r in rows:
        where = f"{config}/{r.get('item_id')}"
        if tuple(r) != la.ROW_FIELDS and set(r) != set(la.ROW_FIELDS):
            problems.append(f"{where}: row fields differ from the row shape")
            continue
        if r["config"] != config:
            problems.append(f"{where}: config field is {r['config']!r}")
        if r["layers_requested"] != layers:
            problems.append(f"{where}: layers_requested is {r['layers_requested']}, expected {layers}")
        if r["layers_executed"] != names:
            problems.append(f"{where}: layers_executed is {r['layers_executed']}, expected {names}")
        if r["error"]:
            problems.append(f"{where}: row carries an error")
        if r["action"] not in sp.RANK:
            problems.append(f"{where}: unexpected action {r['action']!r}")
        pla = r["per_layer_action"]
        if sorted(pla) != sorted(names) or not set(pla.values()) <= LAYER_STATUS_ACTIONS:
            problems.append(f"{where}: per_layer_action does not match the executed layers")
            continue
        # Rules: the runtime skips layers only after a regex BLOCK (pipeline.py), so a row with any SKIPPED layer has
        # regex DETECTED, action BLOCK, and exactly the configuration's non-regex layers SKIPPED. An action other than
        # ALLOW needs at least one DETECTED layer; ALLOW with DETECTED is legal, because context-only S0/S1 results
        # map to ALLOW in the classification policy.
        if "SKIPPED" in pla.values():
            skipped = sorted(n for n, v in pla.items() if v == "SKIPPED")
            if pla.get("regex") != "DETECTED" or r["action"] != "BLOCK" or skipped != sorted(n for n in names if n != "regex"):
                problems.append(f"{where}: SKIPPED layers need regex DETECTED, action BLOCK and exactly the non-regex layers skipped")
        if r["action"] in ("WARN", "BLOCK") and "DETECTED" not in pla.values():
            problems.append(f"{where}: action {r['action']} without any DETECTED layer")
    return problems


def derive_config(config, rows, reference, clusters, n_boot, seed=sp.SEED):
    problems = validate_rows(config, rows, reference)
    if problems:
        raise ValueError("; ".join(problems[:10]))
    predictions = {r["item_id"]: r["action"] for r in rows}
    report = sp.arm_report(config, predictions, reference, clusters, n_boot, seed, executed_ok=True, spec=la.config_spec(config))
    report.pop("predictions")
    report["config"] = report.pop("arm")
    report["rows"] = sorted(rows, key=lambda r: r["item_id"])
    report["skipped_counts"] = {n: sum(r["per_layer_action"][n] == "SKIPPED" for r in rows)
                                for n in (sp.LAYER_NAMES[v] for v in la.CONFIGS[config])}
    return report


def derive_mcnemar(configs):
    """Exact McNemar of every non-reference configuration against ``full`` on predicted-positive; configs hold rows."""
    positive = {c: {r["item_id"]: la.predicted_positive(r["action"]) for r in block["rows"]} for c, block in configs.items()}
    return {c: {"versus": la.REFERENCE_CONFIG, **la.mcnemar_exact(positive[c], positive[la.REFERENCE_CONFIG])}
            for c in la.CONFIGS if c != la.REFERENCE_CONFIG}


def derive_reference(arm_predictions, configs, reference):
    full = {r["item_id"]: r["action"] for r in configs[la.REFERENCE_CONFIG]["rows"]}
    if set(arm_predictions) != set(full):
        raise ValueError("the 13a product predictions cover different items than the ablation")
    differing = sorted(i for i in full if full[i] != arm_predictions[i])
    spec = sp.ARMS["product"]
    rows = sp.joined_rows(arm_predictions, reference)
    return {"arm": "product", "layers_requested": spec["layers"], "scope_label": spec["scope_label"], "n": len(rows),
            "predictions": dict(sorted(arm_predictions.items())), "metrics": sp.metrics_of(rows),
            "full_agreement": {"identical": len(full) - len(differing), "differing": len(differing), "differing_ids": differing}}


def derive_all(rows_by_config, arm_predictions, reference, clusters, n_boot):
    if set(rows_by_config) != set(la.CONFIGS):
        raise ValueError("the record needs exactly the seven configurations")
    configs = {c: derive_config(c, rows_by_config[c], reference, clusters, n_boot) for c in la.CONFIGS}
    return {"configs": configs, "mcnemar": derive_mcnemar(configs),
            "reference_13a": derive_reference(arm_predictions, configs, reference)}


# ---------------------------------------------------------------- build
def read_rows_dir(rows_dir):
    rows_dir = Path(rows_dir)
    run = json.loads((rows_dir / "run.json").read_text(encoding="utf8"))
    if run.get("complete") is not True:
        raise SystemExit("run.json does not say complete; a partial ablation is not recorded")
    return {c: la.load_rows(rows_dir / f"rows_{c}.jsonl") for c in la.CONFIGS}


def build_record(rows_dir, freeze_dir, arms_dir, date, branch, record_rel, host="", commands=None, n_boot=N_BOOT):
    freeze_dir = Path(freeze_dir)
    freeze = json.loads((freeze_dir / "iaa.json").read_text(encoding="utf8"))
    top = hev.repo_top(freeze_dir)
    _main, _pilot, adjudicated = hev.label_files(freeze_dir / "labels")
    reference = schema.read_labels(adjudicated, version=2)
    clusters = freeze["clusters"]
    arm = json.loads((Path(arms_dir) / "arm_product.json").read_text(encoding="utf8"))
    derived = derive_all(read_rows_dir(rows_dir), arm["predictions"], reference, clusters, n_boot)
    status = subprocess.run(["git", "-C", str(top), "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    sha = subprocess.run(["git", "-C", str(top), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    freeze_rel = freeze_dir.resolve().relative_to(top.resolve()).as_posix()
    return {
        "schema": RECORD_SCHEMA, "study_id": f"LAYERABL-{date}",
        "chain": {"threat": "a single-layer failure mode that leaks or over-blocks",
                  "defense": "layered detection",
                  "experiment": "seven layer configurations scored on the frozen 13a items",
                  "metric": "precision, recall, specificity, F1, under- and over-enforcement per configuration; exact McNemar tests against full",
                  "evidence": "this record, the per-item rows it holds and the commit that froze the labels"},
        "build": {"branch": branch, "sha": sha, "clean": status == ""},
        "host": host, "run_dates": [date], "commands": commands or [],
        "scope_label": la.SCOPE_LABEL,
        "bootstrap": {"unit": "quota_cell", "replicates": n_boot, "seed": sp.SEED},
        "freeze": {"labels_dir": f"{freeze_rel}/labels", "files": freeze["files"]},
        "clusters": clusters,
        **derived,
        "not_established": NOT_ESTABLISHED,
        "user_actions": ["approve the ablation scope (D11)", "approve the host lock window"],
        "record_path": record_rel,
    }


def cmd_build(args):
    out_dir = Path(args.out_dir)
    stem = f"layer-ablation-{args.date}"
    record = build_record(args.rows_dir, args.freeze_dir, args.arms_dir, args.date, args.branch,
                          f"{out_dir.as_posix()}/{stem}.json", args.host, args.commands_run, args.n_boot)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{stem}.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf8")
    (out_dir / f"{stem}.md").write_text(render_markdown(record), encoding="utf8")
    print(json.dumps({"record": f"{stem}.json"}))
    return 0


# ---------------------------------------------------------------- rendering
def render_markdown(record):
    fmt = hev.fmt
    lines = [f"# {record['study_id']}: detector-layer ablation", "",
             f"Scope: {record['scope_label']}. Build {record['build']['branch']} {record['build']['sha'][:12]} "
             f"(clean: {record['build']['clean']}).", "",
             "This is an explicitly requested detector ablation. The semantic-only configuration is not LLM-only evidence.", "",
             "## Scores against the adjudicated labels", "",
             "| Config | Layers | Metric | Value | 95% CI | num/den |", "|---|---|---|---|---|---|"]
    for config in la.CONFIGS:
        block = record["configs"][config]
        for name in hev.METRIC_ORDER:
            m = block["metrics"][name]
            lines.append(f"| {config} | {block['layers_requested']} | {name} | {fmt(m['value'])} | "
                         f"{fmt(m['ci95'][0])} to {fmt(m['ci95'][1])} | {m['num']}/{m['den']} |")
    lines += ["", "## Layers skipped by the regex-first order", "",
              "Configurations that contain regex run it first and the runtime skips the later layers on some items, so "
              "they short-circuit and are not independent unions of their layers. This matches the 13a product pipeline.", "",
              "| Config | Layer | Skipped items | n |", "|---|---|---|---|"]
    for config in la.CONFIGS:
        block = record["configs"][config]
        for layer in (sp.LAYER_NAMES[v] for v in la.CONFIGS[config]):
            count = block["skipped_counts"][layer]
            lines.append(f"| {config} | {layer} | {count} | {block['n']} |")
    lines += ["", "## Exact McNemar tests against full (predicted positive, unadjusted)", "",
              "| Config | Only config positive | Only full positive | Discordant | p |", "|---|---|---|---|---|"]
    for config in (c for c in la.CONFIGS if c != la.REFERENCE_CONFIG):
        t = record["mcnemar"][config]
        lines.append(f"| {config} | {t['only_config']} | {t['only_reference']} | {t['discordant']} | {t['p_value']:.4g} |")
    ref = record["reference_13a"]
    agree = ref["full_agreement"]
    lines += ["", "## 13a reference", "",
              f"The 13a `{ref['arm']}` arm (layers {ref['layers_requested']}, {ref['scope_label']}): the full configuration "
              f"gives the same action on {agree['identical']} of {ref['n']} items ({agree['differing']} differ).", "",
              "## Not established", ""] + [f"- {item}" for item in record["not_established"]]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- check
def check_record(record_path, root=None, arms_dir=None):
    """Re-derive the record. Clusters and label hashes are compared with the committed freeze record (iaa.json), and
    the 13a arm_product.json predictions in ``arms_dir`` (required) with the stored ones: the record never vouches for
    its own 13a reference."""
    record_path = Path(record_path)
    record = json.loads(record_path.read_text(encoding="utf8"))
    problems = []
    for key in REQUIRED_HEADER + ["configs", "mcnemar", "reference_13a", "freeze", "clusters", "bootstrap"]:
        if key not in record:
            problems.append(f"missing field {key}")
    if record.get("schema") != RECORD_SCHEMA:
        problems.append("schema is not " + RECORD_SCHEMA)
    if record.get("scope_label") != la.SCOPE_LABEL:
        problems.append("scope_label is not " + la.SCOPE_LABEL)
    if problems:
        return problems
    root = Path(root) if root else (hev.repo_top(record_path.resolve().parent) or Path("."))
    labels_dir = root / record["freeze"]["labels_dir"]
    hev.close(record["freeze"]["files"], hev.file_hashes(labels_dir.parent, labels_dir), "freeze.files", problems)
    _main, _pilot, adjudicated = hev.label_files(labels_dir)
    if adjudicated is None:
        return problems + ["labels/adjudicated.csv missing"]
    iaa_path = labels_dir.parent / "iaa.json"
    if not iaa_path.is_file():
        return problems + ["the freeze record iaa.json is missing"]
    freeze = json.loads(iaa_path.read_text(encoding="utf8"))
    hev.close(record["freeze"]["files"], freeze.get("files"), "freeze.files vs iaa.json", problems)
    hev.close(record["clusters"], freeze.get("clusters"), "clusters vs iaa.json", problems)
    if arms_dir is None:
        problems.append("--arms-dir (the 13a arm_product.json source) is required")
    else:
        arm_path = Path(arms_dir) / "arm_product.json"
        if not arm_path.is_file():
            problems.append("arm_product.json is missing from --arms-dir")
        else:
            hev.close(record["reference_13a"]["predictions"],
                      json.loads(arm_path.read_text(encoding="utf8")).get("predictions"), "reference_13a.predictions vs arm_product.json", problems)
    reference = schema.read_labels(adjudicated, version=2)
    try:
        rows_by_config = {c: record["configs"][c]["rows"] for c in la.CONFIGS}
        if set(record["configs"]) != set(la.CONFIGS):
            return problems + ["the record must hold exactly the seven configurations"]
        boot = record["bootstrap"]
        derived = derive_all(rows_by_config, record["reference_13a"]["predictions"], reference, record["clusters"],
                             boot["replicates"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        return problems + [f"cannot re-derive: {exc}"]
    if boot.get("seed") != sp.SEED or boot.get("unit") != "quota_cell":
        problems.append("bootstrap unit or seed differs from the fixed values")
    for key in ("configs", "mcnemar", "reference_13a"):
        hev.close(record[key], json.loads(json.dumps(derived[key])), key, problems)
    md = record_path.with_suffix(".md")
    if not md.is_file():
        problems.append(f"the Markdown file {md.name} is missing")
    elif md.read_text(encoding="utf8") != render_markdown(record):
        problems.append("the Markdown does not equal the rendering of the JSON")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", metavar="RECORD_JSON")
    parser.add_argument("--arms-dir", help="required with --check: directory of the 13a arm_product.json to compare predictions with")
    sub = parser.add_subparsers(dest="command")
    b = sub.add_parser("build")
    b.add_argument("--rows-dir", required=True)
    b.add_argument("--freeze-dir", required=True)
    b.add_argument("--arms-dir", required=True)
    b.add_argument("--date", required=True)
    b.add_argument("--out-dir", default="paper/research")
    b.add_argument("--branch", default="feat/asiaccs-s13e")
    b.add_argument("--host", default="")
    b.add_argument("--n-boot", type=int, default=N_BOOT)
    b.add_argument("--command", dest="commands_run", action="append", default=[])
    args = parser.parse_args(argv)
    if args.check:
        problems = check_record(args.check, arms_dir=args.arms_dir)
        print(json.dumps({"record": args.check, "ok": not problems, "problem_count": len(problems), "problems": problems[:50]}))
        return 1 if problems else 0
    if args.command == "build":
        return cmd_build(args)
    parser.error("give --check or the build sub-command")


if __name__ == "__main__":
    sys.exit(main())
