#!/usr/bin/env python
"""Stage 13e detector-layer ablation: score seven layer configurations on the frozen Stage 13a items.

Scope label: ``product pipeline (in-process)``. This is an explicitly requested detector ablation, kept apart from
LLM-only results. The ``semantic`` configuration runs the semantic layer through the same in-process pipeline client
as Stage 13a, but it is NOT LLM-only evidence and must not be reported as such; the LLM-only arm of 13a
(``semantic_only`` in score_privoke.py) is the separate record. The legacy combined-protocol command and its
``--allow-product-pipeline`` flag are not used.

Configurations (protobuf DetectionLayer numbers: 2 regex, 3 NER, 4 semantic):
  regex [2], ner [3], semantic [4], regex+ner [2,3], regex+semantic [2,4], ner+semantic [3,4], full [2,3,4]
Every request names its layers explicitly; an empty list is refused before anything is sent (the runtime reads an
empty list as the whole pipeline). The executed layers of every response are asserted against the request, and a
layer error, a response error or an executed-layer mismatch aborts the run: there is no partial configuration.

Usage (host Python, the pipeline interpreter evaluation/.venv-v1-v3-pipeline; takes the host lock; needs the 13a
freeze; no model runs when the offline tests are used):
  python evaluation/layer_ablation.py --freeze-dir docs/research/s13a --sheet <packet/sheets/main_A.csv> \
      --key <packet/key/sampling_key.jsonl> [--out <dir>] [--config all|<name>] [--n-boot 1000]
  python evaluation/layer_ablation.py --smoke        # one invented sentence per configuration, no labels needed
Defaults: --out is ``evaluation/results/s13e`` of the main checkout (Git-ignored); --release-dir and --generated
default to the main checkout like score_privoke.py.

Outputs under --out hold ids and actions only, never prompt text: ``rows_<config>.jsonl`` with one row per item
  {item_id, config, layers_requested, layers_executed, action, per_layer_action, error}
and ``run.json`` (written last; its ``complete`` flag is true only when every selected configuration finished).
``layers_executed`` lists the layers the runtime listed in its response, in order, skipped ones included (under the
regex-first order, which the 13a product pipeline also uses, a regex-containing configuration may have its later layers
reported ``skipped``; such configurations short-circuit and are not independent layer unions). The runtime reports no action per layer, so
``per_layer_action`` records what each executed layer did: ``DETECTED`` (it returned results), ``NONE`` (it ran and
returned none) or ``SKIPPED`` (the regex-first order skipped it). ``error`` is empty on every written row because an
error aborts. Aggregates and McNemar tests are built by layer_ablation_report.py from these rows and the 13a labels.
"""
from __future__ import annotations

import argparse
import json
import sys
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "annotation"))
import annotation_schema as schema  # noqa: E402
import s13_paths  # noqa: E402
import score_privoke as sp  # noqa: E402

SCOPE_LABEL = "product pipeline (in-process)"
JUSTIFICATION = ("Explicitly requested detector ablation (Stage 13e); not LLM-only evidence for the semantic "
                 "configuration. Separate from the 13a LLM-only arm.")
CONFIGS = {
    "regex": [2], "ner": [3], "semantic": [4], "regex+ner": [2, 3], "regex+semantic": [2, 4],
    "ner+semantic": [3, 4], "full": [2, 3, 4],
}
REFERENCE_CONFIG = "full"
SKIP_ERROR = "Skipped after regex returned BLOCK."  # the runtime's exact text for a layer skipped after a regex BLOCK
SEED = sp.SEED
SMOKE_TEXT = sp.SMOKE_TEXT
ROW_FIELDS = ("item_id", "config", "layers_requested", "layers_executed", "action", "per_layer_action", "error")


def config_spec(config):
    return {"layers": CONFIGS[config], "scope_label": SCOPE_LABEL, "justification": JUSTIFICATION}


def per_layer_action(layers):
    """{layer name: DETECTED | NONE | SKIPPED} from the response's layer entries (no per-layer action exists)."""
    out = {}
    for item in layers:
        if item["status"] == "skipped":
            out[item["layer"]] = "SKIPPED"
        else:
            out[item["layer"]] = "DETECTED" if item.get("n_results", 0) else "NONE"
    return out


def run_config(items, config, analyse, expected_checksum=None):
    """items: [{item_id, text}]; analyse(text, request_id, layers) -> {action, layers, metadata, error?}.

    Returns the rows of one configuration. The layer list is checked before the first request; any error or
    executed-layer mismatch raises (LayerAssertionError) and no row of the configuration is returned."""
    if config not in CONFIGS:
        raise ValueError(f"unknown configuration {config!r}")
    layers = sp.require_layers(CONFIGS[config])
    rows = []
    for item in items:
        response = analyse(item["text"], f"s13e-{config}-{item['item_id']}", list(layers))
        if response.get("error"):
            raise sp.LayerAssertionError(f"{config}: the response carries an error: {response['error']!r}")
        for entry in response["layers"]:
            if entry.get("error") and not (entry["status"] == "skipped" and entry["error"] == SKIP_ERROR):
                raise sp.LayerAssertionError(f"{config}: layer {entry['layer']} carries an error: {entry['error']!r}")
        sp.assert_layers(response["layers"], layers, expected_checksum, response.get("metadata"))
        if response["action"] not in sp.RANK:
            raise sp.LayerAssertionError(f"unexpected action {response['action']!r}")
        if any(entry["status"] == "skipped" for entry in response["layers"]) and response["action"] != "BLOCK":
            raise sp.LayerAssertionError(f"{config}: a layer was skipped but the action is {response['action']!r}, not BLOCK")
        rows.append({"item_id": item["item_id"], "config": config, "layers_requested": list(layers),
                     "layers_executed": [entry["layer"] for entry in response["layers"]],
                     "action": response["action"], "per_layer_action": per_layer_action(response["layers"]),
                     "error": ""})
    return rows


def predicted_positive(action):
    return action in ("WARN", "BLOCK")


def mcnemar_exact(a_positive, b_positive):
    """Exact two-sided McNemar test on paired binary outcomes {item_id: bool}; a = the configuration, b = the reference.

    ``only_a`` counts items positive under a only, ``only_b`` under b only; p is the exact binomial (p = 0.5) two-sided
    value on the discordant pairs, min(1, 2 * P(X <= min(only_a, only_b))), and 1 when there are none."""
    if set(a_positive) != set(b_positive):
        raise ValueError("the two outcomes cover different items")
    only_a = sum(a_positive[i] and not b_positive[i] for i in a_positive)
    only_b = sum(b_positive[i] and not a_positive[i] for i in a_positive)
    n = only_a + only_b
    if n == 0:
        p = 1.0
    else:
        tail = sum(comb(n, k) for k in range(min(only_a, only_b) + 1))
        p = min(1.0, 2 * tail / 2 ** n)
    return {"only_config": only_a, "only_reference": only_b, "discordant": n,
            "concordant": len(a_positive) - n, "n": len(a_positive), "p_value": p}


def write_rows(out, config, rows):
    path = Path(out) / f"rows_{config}.jsonl"
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf8")
    return path


def load_rows(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf8").splitlines() if line.strip()]


def selected_configs(name):
    if name == "all":
        return list(CONFIGS)
    if name not in CONFIGS:
        raise SystemExit(f"unknown configuration {name!r}; choose from {sorted(CONFIGS)} or all")
    return [name]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--freeze-dir", help="docs/research/s13a (holds iaa.json and labels/)")
    p.add_argument("--sheet", help="blank main sheet with the text (packet directory, outside Git)")
    p.add_argument("--key", help="sampling_key.jsonl")
    p.add_argument("--out", default=str(s13_paths.main_results_dir() / "s13e"), help="directory for rows_<config>.jsonl")
    p.add_argument("--smoke", action="store_true", help="one invented sentence per configuration; no labels needed")
    p.add_argument("--config", default="all", help="all or one of " + ", ".join(CONFIGS))
    p.add_argument("--release-dir", default=str(s13_paths.main_checkout() / "models" / "standard-releases"))
    p.add_argument("--generated", default=str(s13_paths.main_checkout() / "extension" / "client-runtime" / "generated"))
    args = p.parse_args(argv)
    configs = selected_configs(args.config)

    if args.smoke:
        with sp.HostLock(stage="13e"):
            runtime, checksum = sp.make_runtime(args.release_dir, args.generated)
            for config in configs:
                row = run_config([{"item_id": "smoke", "text": SMOKE_TEXT}], config, runtime.analyse_layers, checksum)[0]
                print(json.dumps({"smoke": config, "layers_requested": row["layers_requested"],
                                  "layers_executed": row["layers_executed"], "action": row["action"]}))
        return
    for name in ("freeze_dir", "sheet", "key"):
        if not getattr(args, name):
            p.error(f"--{name.replace('_', '-')} is required unless --smoke is given")
    sp.verify_freeze(args.freeze_dir, args.sheet, args.key)  # refuses before anything else happens
    reference = schema.read_labels(Path(args.freeze_dir) / "labels" / "adjudicated.csv", version=2)
    items = sp.load_items(args.sheet, reference)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "run.json").unlink(missing_ok=True)  # a stale completion marker never survives a new run
    with sp.HostLock(stage="13e"):
        runtime, checksum = sp.make_runtime(args.release_dir, args.generated)
        done = {}
        for config in configs:
            rows = run_config(items, config, runtime.analyse_layers, checksum)
            write_rows(out, config, rows)
            done[config] = len(rows)
            print(json.dumps({"config": config, "n": len(rows), "scope_label": SCOPE_LABEL}))
        meta = {"complete": set(done) == set(CONFIGS), "configs": done, "scope_label": SCOPE_LABEL,
                "semantic_identity": runtime.identity}
        (out / "run.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
