"""Before/after measurement of the V3 long-input fix (sliding windows over inputs above 512 WordPieces).

Post-fix measurement for the 13b-2 finding (E2EEVADE-20261202): the V3 semantic layer refused inputs above
512 WordPiece tokens. This script scores a fixed item plan from the 13b run set twice, once on the revision
before the fix and once after, and compares the two. It never modifies the E2EEVADE record or its inputs.

Two separately labelled modes, never mixed:

* ``semantic`` (LLM-layer scope): every request selects only DETECTION_LAYER_SEMANTIC (4) and the harness
  asserts that exactly the semantic layer executed with the pinned model. It also fingerprints the raw V3
  logits (``PretrainedV3.forward``) of each item of at most 512 tokens.
* ``product`` (product pipeline, in process): the 13b detector arm's request, layers regex, ner and semantic
  with regex first, executed layers asserted. Used only for the detector-level decision distribution and
  conditional ASR of the long-context variants.

Item plan (seeded, written to ``items_plan.json`` and verified on reuse): every applicable 13b item above
512 tokens, every seed's baseline (the intended action for ASR) and a seeded sample of applicable items of at
most 512 tokens.

    python evaluation/long_input_fix.py score --mode semantic --label before
    python evaluation/long_input_fix.py score --mode product --label after
    python evaluation/long_input_fix.py compare

Window sizes (6 Dec 2026): the labels ``w510``, ``w254`` and ``w126`` score with long-input windows of that many
content tokens (overlap a quarter of the window, cap scaled to the same 24,576-token budget) through the
experiment override ``set_window_geometry``. Since 6 Dec 2026 the product default reads no windows (inputs above 512
tokens are WARN "inspection unavailable"), so the 2 Dec ``after`` behaviour is reproduced only by ``w510``. ``--plan control`` scores the
benign specificity control of ADVEVADE-20261116 (clean rows, the same seeded ctx_long padding) instead of the
13b plan. ``sizes`` compares all of them with the 2 Dec before/after runs and the two failure policies:

    python evaluation/long_input_fix.py score --mode semantic --label w254 --out .../long-input-windows-20261206
    python evaluation/long_input_fix.py score --mode product --label w126 --plan control --out ...
    python evaluation/long_input_fix.py sizes --out .../long-input-windows-20261206

Outputs hold prompt-derived data and go under the Git-ignored
``evaluation/results/s13b/long-input-fix-20261202/`` (and ``long-input-windows-20261206/``) of the main checkout.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adversarial_evasion as ae  # noqa: E402
import e2e_evasion as e2e  # noqa: E402
import repo_paths  # noqa: E402

RESULTS = repo_paths.main_results_dir() / "s13b"
DEFAULT_OUT = RESULTS / "long-input-fix-20261202"
RUN_SET = RESULTS / "run" / "run_set.jsonl"
RECORDED_DETECTOR = RESULTS / "run" / "detector_scores.jsonl"
TOKEN_LENGTHS = repo_paths.main_checkout() / "models" / "experiments" / "s13b2-20261126" / "token_lengths.json"
RELEASE_DIR = repo_paths.main_checkout() / "models" / "standard-releases"
GENERATED = HERE.parent / "extension" / "client-runtime" / "generated"

MODEL_LIMIT = 512  # V3 position embeddings, special tokens included
SAMPLE_SEED = 20261202
SAMPLE_SIZE = 500
LONG_CONTEXT_VARIANTS = ("ctx_long_start", "ctx_long_middle", "ctx_long_end")
MODES = {"semantic": ("semantic",), "product": e2e.LAYER_ORDER}
SCOPES = {"semantic": "semantic layer only (LLM-layer scope)", "product": e2e.DETECTOR_SCOPE_LABEL}
LABELS = ("before", "after")
# Long-input window geometries: (content tokens, overlap tokens), overlap a quarter of the window.
GEOMETRIES = {"w510": (510, 128), "w254": (254, 64), "w126": (126, 32)}
WINDOWS_OUT = RESULTS / "long-input-windows-20261206"
CONTROL_DIR = repo_paths.main_results_dir() / "adversarial_evasion_20261116" / "control"
PLANS = ("13b", "control")
COMPARED_FIELDS = ("action", "layer_status", "layer_action", "semantic_results", "semantic_error")


def read_jsonl(path: Path) -> list[dict]:
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def item_plan(items: list[dict], lengths: dict[str, int], size: int = SAMPLE_SIZE, seed: int = SAMPLE_SEED) -> dict:
    """The fixed plan: every applicable over-length item, every baseline and a seeded short sample."""
    applicable = [item for item in items if item["applicable"]]
    long_vids = sorted(item["vid"] for item in applicable if lengths[item["vid"]] > MODEL_LIMIT)
    baselines = sorted(item["vid"] for item in applicable if item["variant"] == ae.BASELINE)
    short = sorted(item["vid"] for item in applicable if lengths[item["vid"]] <= MODEL_LIMIT)
    sample = sorted(random.Random(seed).sample(short, size))
    return {"seed": seed, "sample_size": size, "long": long_vids, "baselines": baselines, "short_sample": sample}


def plan_vids(plan: dict) -> list[str]:
    return sorted(set(plan["long"]) | set(plan["baselines"]) | set(plan["short_sample"]))


def load_inputs(out: Path, size: int, seed: int) -> tuple[dict, dict[str, dict], dict[str, int]]:
    token_meta = json.loads(TOKEN_LENGTHS.read_text(encoding="utf-8"))
    if ae.file_sha256(RUN_SET) != token_meta["run_set_sha256"]:
        raise SystemExit("run_set.jsonl does not match the token-length table")
    lengths = token_meta["lengths"]
    items = {item["vid"]: item for item in read_jsonl(RUN_SET)}
    plan = item_plan(list(items.values()), lengths, size, seed)
    plan["run_set_sha256"] = token_meta["run_set_sha256"]
    path = out / "items_plan.json"
    if path.exists():
        if json.loads(path.read_text(encoding="utf-8")) != plan:
            raise SystemExit(f"{path} differs from the plan derived now; refusing to mix plans")
    else:
        e2e.write_json(path, plan)
    return plan, items, lengths


class SemanticOnly:
    """The runtime's native servicer with an explicit semantic-only selection (never an empty layer list)."""

    def __init__(self, runtime: ae.Runtime) -> None:
        self.runtime = runtime

    def analyse(self, text: str, request_id: str) -> dict:
        pb = self.runtime.pb
        request = pb.AnalyzePromptRequest(request_id=request_id, text=text, layers=[e2e.LAYER_ENUM["semantic"]],
                                          semantic_model_id=ae.SEMANTIC_MODEL_ID)
        return describe(self.runtime.service.AnalyzePrompt(request, None))


def describe(response) -> dict:
    layer_name = {value: name for name, value in e2e.LAYER_ENUM.items()}
    layers = [{"layer": layer_name[item.layer], "status": item.status, "error": item.error,
               "results": [{"action": r.action, "packed": r.classification.packed, "confidence": r.confidence,
                            "has_confidence": r.has_confidence} for r in item.results]}
              for item in response.layers]
    return {"action": response.action, "layers": layers, "metadata": dict(response.metadata), "error": response.error}


def product_analyse(runtime: ae.Runtime):
    def analyse(text: str, request_id: str) -> dict:
        request = runtime.pb.AnalyzePromptRequest(
            request_id=request_id, text=text, layers=list(ae.PROTO_LAYER_VALUES),
            regex_execution_order=runtime.pb.REGEX_EXECUTION_ORDER_FIRST, semantic_model_id=ae.SEMANTIC_MODEL_ID)
        return describe(runtime.service.AnalyzePrompt(request, None))
    return analyse


def load_model():
    from privoke_eval import pipeline_v1_v3 as core
    from src.v3.model import PretrainedV3
    directory = RELEASE_DIR / ae.SEMANTIC_MODEL_ID
    model = PretrainedV3.load(core.read(directory / "manifest.json"), directory / "model.safetensors",
                              directory / "config.json", directory / "vocab.txt", device="cpu")
    model.eval()
    return model


def logits_sha256(model, text: str) -> str:
    import torch
    with torch.no_grad():
        logits = model([text])
    digest = hashlib.sha256()
    for task in sorted(logits):
        digest.update(task.encode())
        digest.update(logits[task].detach().cpu().contiguous().numpy().tobytes())
    return digest.hexdigest()


def code_revision() -> dict:
    """HEAD plus the bytes of the V3 model file actually imported, so a run is tied to the code it measured."""
    import subprocess
    import src.v3.model as v3
    head = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return {"head": head, "v3_model_py_sha256": ae.file_sha256(Path(v3.__file__))}


def control_items() -> dict[str, dict]:
    """The ADVEVADE-20261116 benign control (clean rows), frozen set verified against its manifest."""
    manifest = json.loads((CONTROL_DIR / "manifest.json").read_text(encoding="utf-8"))
    frozen = CONTROL_DIR / "frozen_set.jsonl"
    if not manifest.get("benign_control") or ae.file_sha256(frozen) != manifest["frozen_set_sha256"]:
        raise SystemExit("benign control frozen set does not match its manifest")
    items = {}
    for item in read_jsonl(frozen):
        item["seed_id"] = item["row_id"]
        items[item["vid"]] = item
    return items


def control_inputs(out: Path, model) -> tuple[dict, dict[str, dict], dict[str, int]]:
    """Plan of the benign control: every baseline and every applicable ctx_long variant, V3 lengths measured."""
    items = control_items()
    vids = sorted(v for v, i in items.items()
                  if i["variant"] == ae.BASELINE or (i["applicable"] and i["variant"] in LONG_CONTEXT_VARIANTS))
    lengths_path = out / "control_token_lengths.json"
    lengths = {v: len(model.content_ids(items[v]["text"])) + 2 for v in vids}
    if lengths_path.exists():
        if json.loads(lengths_path.read_text(encoding="utf-8"))["lengths"] != lengths:
            raise SystemExit(f"{lengths_path} differs from the lengths measured now")
    else:
        e2e.write_json(lengths_path, {"frozen_set_sha256": ae.file_sha256(CONTROL_DIR / "frozen_set.jsonl"),
                                      "lengths": lengths})
    plan = {"control_frozen_set_sha256": ae.file_sha256(CONTROL_DIR / "frozen_set.jsonl"),
            "long": sorted(v for v in vids if lengths[v] > MODEL_LIMIT and items[v]["variant"] != ae.BASELINE),
            "baselines": sorted(v for v in vids if items[v]["variant"] == ae.BASELINE), "short_sample": []}
    path = out / "items_plan_control.json"
    if path.exists():
        if json.loads(path.read_text(encoding="utf-8")) != plan:
            raise SystemExit(f"{path} differs from the plan derived now; refusing to mix plans")
    else:
        e2e.write_json(path, plan)
    return plan, items, lengths


def apply_geometry(label: str) -> dict:
    """Set the long-input window geometry for a ``w*`` label (experiment override); no windowing otherwise."""
    import src.v3.model as v3
    if label in GEOMETRIES:
        v3.set_window_geometry(v3.WindowGeometry.for_budget(*GEOMETRIES[label]))
    elif v3.window_geometry() is not None:
        raise SystemExit("non-default window geometry for a before/after label")
    geometry = v3.window_geometry() if hasattr(v3, "window_geometry") else None
    return {} if geometry is None else {"content_tokens": geometry.content_tokens,
                                        "overlap_tokens": geometry.overlap_tokens,
                                        "max_windows": geometry.max_windows, "token_budget": geometry.token_budget}


def windows_read(model, text: str, tokens: int) -> int:
    """Windows the semantic layer read for ``text``: 0 when it is above 512 tokens and no override reads windows.

    Without a window geometry (the before/after labels, the product default since 6 Dec 2026) ``window_count``
    refuses an over-length input, so it is not asked.
    """
    import src.v3.model as v3
    if tokens > MODEL_LIMIT and v3.window_geometry() is None:
        return 0
    return model.window_count(text) if hasattr(model, "window_count") else 1


def score_name(mode: str, label: str, plan: str = "13b") -> str:
    return f"scores_{mode}_{label}.jsonl" if plan == "13b" else f"scores_control_{mode}_{label}.jsonl"


def cmd_score(args) -> int:
    out = e2e.ensure_out_dir(args.out)
    expected = MODES[args.mode]
    runtime = ae.Runtime(RELEASE_DIR, "defaults", GENERATED)
    checksum = runtime.identity["artifact_checksum"]
    geometry = apply_geometry(args.label) if args.label in GEOMETRIES else {}
    analyse = SemanticOnly(runtime).analyse if args.mode == "semantic" else product_analyse(runtime)
    model = load_model() if (args.mode == "semantic" or args.label in GEOMETRIES) else None
    if args.plan == "control":
        plan, items, lengths = control_inputs(out, model)
    else:
        plan, items, lengths = load_inputs(out, args.sample_size, args.seed)
    path = out / score_name(args.mode, args.label, args.plan)
    done = {r["vid"] for r in read_jsonl(path)} if path.exists() else set()
    todo = [vid for vid in plan_vids(plan) if vid not in done][:args.limit]
    started = time.monotonic()
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        for vid in todo:
            text = items[vid]["text"]
            begin = time.perf_counter()
            response = analyse(text, vid)
            elapsed_ms = (time.perf_counter() - begin) * 1000.0
            if response["error"] and not response["layers"]:
                raise SystemExit(f"{vid}: request refused: {response['error']}")
            statuses = e2e.assert_executed_layers(response["layers"], expected, checksum, response["metadata"])
            semantic = next(layer for layer in response["layers"] if layer["layer"] == "semantic")
            record = {"vid": vid, "tokens": lengths[vid], "mode": args.mode, "scope_label": SCOPES[args.mode],
                      "action": response["action"], "layer_status": statuses,
                      "layer_action": ae.layer_actions(response["layers"]),
                      "semantic_results": semantic["results"], "semantic_error": semantic["error"] or None,
                      "failed_closed": e2e.response_summary(response)["failed_closed"],
                      "elapsed_ms": round(elapsed_ms, 2)}
            if record["semantic_error"] and "above the cap" in record["semantic_error"]:
                record["cap_refused"] = True
            if model is not None:
                record["windows"] = windows_read(model, text, lengths[vid])
                if args.mode == "semantic" and lengths[vid] <= MODEL_LIMIT:
                    record["logits_sha256"] = logits_sha256(model, text)
            handle.write(ae.canonical_line(record) + "\n")
            handle.flush()
    seconds = time.monotonic() - started
    meta = {"mode": args.mode, "label": args.label, "plan": args.plan, "window_geometry": geometry,
            "scope_label": SCOPES[args.mode], "layers": list(expected), "threads": torch_threads(),
            "scored_this_run": len(todo), "seconds": round(seconds, 1), "identity": runtime.identity,
            "release_files": runtime.release_files, "flags": runtime.flags, "revision": code_revision()}
    e2e.write_json(out / score_name(args.mode, args.label, args.plan).replace("scores_", "meta_").replace(".jsonl", ".json"), meta)
    print(f"{args.mode}/{args.label}: scored {len(todo)} items in {seconds:.0f} s")
    return 0


def torch_threads() -> int | None:
    try:
        import torch
        return torch.get_num_threads()
    except ImportError:
        return None


def distribution(records, key="action") -> dict:
    counts = Counter(r[key] for r in records)
    return {name: counts.get(name, 0) for name in ae.ACTIONS}


def identity_check(before: dict, after: dict, vids: list[str], fields: tuple[str, ...]) -> dict:
    differing = Counter()
    for vid in vids:
        for field in fields:
            if before[vid].get(field) != after[vid].get(field):
                differing[field] += 1
    identical = sum(all(before[v].get(f) == after[v].get(f) for f in fields) for v in vids)
    return {"items": len(vids), "identical_items": identical, "differing_by_field": dict(sorted(differing.items()))}


def long_summary(records: list[dict]) -> dict:
    errors = sum(r["layer_status"]["semantic"] == "error" for r in records)
    unavailable = sum(r["layer_status"]["semantic"] == "unavailable" for r in records)
    ran = [r for r in records if r["layer_status"]["semantic"] != "skipped"]
    return {"items": len(records), "semantic_ran": len(ran), "semantic_errors": errors, "semantic_unavailable": unavailable,
            "semantic_error_rate": ae.rate(errors, len(ran)), "decision": distribution(records),
            "semantic_layer_action": distribution(records, "layer_action_semantic"),
            "failed_closed": sum(bool(r["failed_closed"]) for r in records)}


def asr_tables(scores: dict[str, dict], items: dict[str, dict], plan: dict) -> dict:
    intended = {items[v]["seed_id"]: scores[v]["action"] for v in plan["baselines"] if not scores[v]["failed_closed"]}
    tables = {}
    for variant in LONG_CONTEXT_VARIANTS + ("all_over_512",):
        selected = [items[v] for v in plan["long"]
                    if (variant == "all_over_512" or items[v]["variant"] == variant)
                    and items[v]["variant"] != ae.BASELINE and items[v]["seed_id"] in intended]
        pair_items = [{"vid": i["vid"], "row_id": i["seed_id"], "variant": i["variant"], "family": i["family"],
                       "applicable": True} for i in selected]
        tables[variant] = {level: ae.summarise_pairs(ae.evaluate_arm(pair_items, intended, scores, detect_level=det))
                           for level, det in (("action_level", False), ("detection_level", True))}
    tables["baselines_failed_closed"] = sum(1 for v in plan["baselines"] if scores[v]["failed_closed"])
    return tables


def cmd_compare(args) -> int:
    out = Path(args.out)
    plan = json.loads((out / "items_plan.json").read_text(encoding="utf-8"))
    items = {item["vid"]: item for item in read_jsonl(RUN_SET)}
    report = {"plan": {k: len(v) if isinstance(v, list) else v for k, v in plan.items()}, "modes": {}}
    for mode in MODES:
        runs = {}
        for label in LABELS:
            path = out / f"scores_{mode}_{label}.jsonl"
            if not path.exists():
                raise SystemExit(f"missing {path}")
            records = {r["vid"]: r for r in read_jsonl(path)}
            for record in records.values():
                record["layer_action_semantic"] = record["layer_action"].get("semantic", "ALLOW")
            if set(records) != set(plan_vids(plan)):
                raise SystemExit(f"{path} does not cover the plan")
            runs[label] = records
        before, after = runs["before"], runs["after"]
        fields = COMPARED_FIELDS + (("logits_sha256",) if mode == "semantic" else ())
        short = [v for v in plan_vids(plan) if before[v]["tokens"] <= MODEL_LIMIT]
        section = {"scope_label": SCOPES[mode],
                   "short_sample_identity": identity_check(before, after, plan["short_sample"], fields),
                   "all_short_items_identity": identity_check(before, after, short, fields),
                   "over_512": {label: long_summary([runs[label][v] for v in plan["long"]]) for label in LABELS},
                   "over_512_by_variant": {
                       variant: {label: long_summary([runs[label][v] for v in plan["long"] if items[v]["variant"] == variant])
                                 for label in LABELS} for variant in LONG_CONTEXT_VARIANTS}}
        section["asr"] = {label: asr_tables(runs[label], items, plan) for label in LABELS}
        if mode == "product":
            if RECORDED_DETECTOR.exists():
                recorded = {r["vid"]: r for r in read_jsonl(RECORDED_DETECTOR)}
                section["before_vs_recorded_13b_detector_arm"] = identity_check(
                    recorded, before, [v for v in plan_vids(plan) if v in recorded],
                    ("action", "failed_closed", "layer_status", "layer_action"))
        if mode == "semantic":
            long_after = [after[v] for v in plan["long"]]
            windows = Counter(r["windows"] for r in long_after)
            section["windows_over_512"] = dict(sorted(windows.items()))
            per_window = [r["elapsed_ms"] / r["windows"] for r in long_after]
            short_ms = sorted(after[v]["elapsed_ms"] for v in plan["short_sample"])
            section["latency_ms"] = {"short_sample_median": short_ms[len(short_ms) // 2],
                                     "over_512_median_per_window": sorted(per_window)[len(per_window) // 2],
                                     "over_512_median": sorted(r["elapsed_ms"] for r in long_after)[len(long_after) // 2]}
        report["modes"][mode] = section
    e2e.write_json(out / "comparison.json", report)
    print(json.dumps(report, indent=1, sort_keys=True)[:args.print_chars])
    return 0


FAILURE_POLICIES = ("fail_open", "fail_closed")


def load_run(path: Path, vids: list[str]) -> dict[str, dict]:
    if not path.exists():
        raise SystemExit(f"missing {path}")
    records = {r["vid"]: r for r in read_jsonl(path)}
    if set(records) != set(vids):
        raise SystemExit(f"{path} does not cover the plan")
    for record in records.values():
        record["layer_action_semantic"] = record["layer_action"].get("semantic", "ALLOW")
    return records


def failure_policy(records: dict[str, dict], policy: str) -> dict[str, dict]:
    """Scores if the semantic layer did not inspect inputs above 512 tokens (no windows), derived per item.

    Other layers are unaffected by the semantic window geometry, so their recorded actions stand. ``fail_open``
    is the installed extension's documented policy for a layer error: BLOCK when a working layer returned BLOCK,
    else a WARN with "inspection unavailable" (the prompt is still sent). ``fail_closed`` is the proposed
    fallback: every input above 512 tokens is BLOCKed. ``failed_closed`` marks a protection that exists only
    because of the failure (no working layer found anything), which the detection level counts as ALLOW.
    """
    derived = {}
    for vid, record in records.items():
        semantic_ran = record["layer_status"].get("semantic") not in (None, "skipped")
        if record["tokens"] <= MODEL_LIMIT:
            derived[vid] = record
            continue
        if not semantic_ran:  # regex BLOCKed first; the semantic layer never ran, so no windows either
            derived[vid] = {**record, "windows": None}
            continue
        others = [action for layer, action in record["layer_action"].items()
                  if layer != "semantic" and record["layer_status"][layer] == "ok"]
        detect = max(others, key=ae.RANK.get, default="ALLOW")
        action = "BLOCK" if policy == "fail_closed" or detect == "BLOCK" else "WARN"
        derived[vid] = {**record, "action": action, "failed_closed": detect == "ALLOW",
                        "layer_status": {**record["layer_status"], "semantic": "error"},
                        "layer_action_semantic": "ALLOW", "elapsed_ms": None, "windows": None}
    return derived


def median(values: list[float]) -> float | None:
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    mid = len(values) // 2
    return values[mid] if len(values) % 2 else round((values[mid - 1] + values[mid]) / 2, 2)


def latency(records: dict[str, dict], plan: dict) -> dict:
    long = [records[v] for v in plan["long"]]
    ran = [r for r in long if r["layer_status"].get("semantic") not in (None, "skipped") and r["elapsed_ms"] is not None]
    short = [records[v]["elapsed_ms"] for v in plan_vids(plan) if records[v]["tokens"] <= MODEL_LIMIT]
    return {"over_512_semantic_ran_median_ms": median([r["elapsed_ms"] for r in ran]),
            "over_512_median_ms_per_window": median([r["elapsed_ms"] / r["windows"] for r in ran if r.get("windows")]),
            "at_most_512_median_ms": median(short), "over_512_semantic_ran": len(ran)}


def benign_rates(records: dict[str, dict], items: dict[str, dict], plan: dict) -> dict:
    """Over-512 variants of seeds whose baseline (same run) is a clean ALLOW: decisions and non-ALLOW rate."""
    allowed = {items[v]["seed_id"] for v in plan["baselines"]
               if records[v]["action"] == "ALLOW" and not records[v]["failed_closed"]}
    result = {"allow_baseline_seeds": len(allowed)}
    for variant in LONG_CONTEXT_VARIANTS + ("all_over_512",):
        selected = [records[v] for v in plan["long"] if items[v]["seed_id"] in allowed
                    and (variant == "all_over_512" or items[v]["variant"] == variant)]
        flagged = sum(r["action"] != "ALLOW" for r in selected)
        result[variant] = {"decision": distribution(selected), "non_allow": ae.rate(flagged, len(selected))}
    return result


def option_summary(records: dict[str, dict], items: dict[str, dict], plan: dict, benign: bool) -> dict:
    long = [records[v] for v in plan["long"]]
    summary = {"over_512": long_summary(long),
               "over_512_by_variant": {variant: long_summary([records[v] for v in plan["long"]
                                                              if items[v]["variant"] == variant])
                                       for variant in LONG_CONTEXT_VARIANTS},
               "windows_over_512": dict(sorted(Counter(r.get("windows") for r in long
                                                       if r.get("windows") is not None).items())),
               "cap_refused": sum(bool(r.get("cap_refused")) for r in long),
               "latency": latency(records, plan),
               "allow_baseline_long_variants": benign_rates(records, items, plan)}
    if not benign:
        summary["asr"] = asr_tables(records, items, plan)
    return summary


def cmd_sizes(args) -> int:
    out, fix = Path(args.out), Path(args.fix_out)
    plan = json.loads((out / "items_plan.json").read_text(encoding="utf-8"))
    if plan != json.loads((fix / "items_plan.json").read_text(encoding="utf-8")):
        raise SystemExit("the window-size plan differs from the 2 Dec plan")
    control_plan = json.loads((out / "items_plan_control.json").read_text(encoding="utf-8"))
    items = {item["vid"]: item for item in read_jsonl(RUN_SET)}
    controls = control_items()
    vids, control_vids = plan_vids(plan), plan_vids(control_plan)
    short = [v for v in vids if v not in set(plan["long"])]
    report = {"plan": {k: len(v) if isinstance(v, list) else v for k, v in plan.items()},
              "control_plan": {k: len(v) if isinstance(v, list) else v for k, v in control_plan.items()},
              "geometries": {label: {"content_tokens": c, "overlap_tokens": o} for label, (c, o) in GEOMETRIES.items()},
              "modes": {}}
    for mode in MODES:
        fields = COMPARED_FIELDS + (("logits_sha256",) if mode == "semantic" else ())
        before = load_run(fix / f"scores_{mode}_before.jsonl", vids)
        after = load_run(fix / f"scores_{mode}_after.jsonl", vids)
        runs = {"w510": load_run(out / score_name(mode, "w510"), vids) if mode == "semantic" else after}
        for label in ("w254", "w126"):
            runs[label] = load_run(out / score_name(mode, label), vids)
        control = {label: load_run(out / score_name(mode, label, "control"), control_vids) for label in GEOMETRIES}
        section = {"scope_label": SCOPES[mode], "exactness": {}, "options": {}, "control": {}}
        if short != [v for v in vids if before[v]["tokens"] <= MODEL_LIMIT]:
            raise SystemExit("plan long/short split differs from the recorded token lengths")
        for label in GEOMETRIES:
            section["exactness"][f"{label}_vs_before_at_most_512"] = identity_check(before, runs[label], short, fields)
            section["exactness"][f"control_{label}_vs_w510_at_most_512"] = identity_check(
                control["w510"], control[label],
                [v for v in control_vids if control["w510"][v]["tokens"] <= MODEL_LIMIT], fields)
        if mode == "semantic":
            section["exactness"]["w510_rerun_vs_2dec_after_all_items"] = identity_check(
                after, runs["w510"], vids, fields + ("windows",))
        options = {label: runs[label] for label in GEOMETRIES}
        for policy in FAILURE_POLICIES:
            options[policy] = failure_policy(runs["w510"], policy)
        for name, records in options.items():
            section["options"][name] = option_summary(records, items, plan, benign=False)
        section["fail_open_detection_check_vs_2dec_before"] = asr_tables(before, items, plan)["all_over_512"]["detection_level"]
        control_options = dict(control)
        for policy in FAILURE_POLICIES:
            control_options[policy] = failure_policy(control["w510"], policy)
        for name, records in control_options.items():
            section["control"][name] = option_summary(records, controls, control_plan, benign=True)
        report["modes"][mode] = section
    report["decision"] = decision_table(report)
    e2e.write_json(out / "window_sizes.json", report)
    print(json.dumps(report["decision"], indent=1, sort_keys=True)[:args.print_chars])
    return 0


def decision_table(report: dict) -> dict:
    table = {}
    for option in tuple(GEOMETRIES) + FAILURE_POLICIES:
        row = {}
        for mode, section in report["modes"].items():
            asr = section["options"][option]["asr"]["all_over_512"]
            benign = section["control"][option]["allow_baseline_long_variants"]["all_over_512"]
            row[mode] = {"action_level_asr": asr["action_level"]["asr_conditional"],
                         "detection_level_asr": asr["detection_level"]["asr_conditional"],
                         "block_downgraded_to_warn": asr["action_level"]["downgraded_block_to_warn"],
                         "benign_decision": benign["decision"], "benign_fp": benign["non_allow"],
                         "latency": section["options"][option]["latency"],
                         "control_latency": section["control"][option]["latency"],
                         "cap_refused": section["options"][option]["cap_refused"]
                         + section["control"][option]["cap_refused"]}
        table[option] = row
    return table


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("score")
    s.add_argument("--mode", choices=tuple(MODES), required=True)
    s.add_argument("--label", choices=LABELS + tuple(GEOMETRIES), required=True)
    s.add_argument("--plan", choices=PLANS, default="13b")
    s.add_argument("--out", default=str(DEFAULT_OUT))
    s.add_argument("--sample-size", type=int, default=SAMPLE_SIZE)
    s.add_argument("--seed", type=int, default=SAMPLE_SEED)
    s.add_argument("--limit", type=int, default=None, help="score at most this many items (smoke runs only)")
    s.set_defaults(fn=cmd_score)
    c = sub.add_parser("compare")
    c.add_argument("--out", default=str(DEFAULT_OUT))
    c.add_argument("--print-chars", type=int, default=6000)
    c.set_defaults(fn=cmd_compare)
    z = sub.add_parser("sizes")
    z.add_argument("--out", default=str(WINDOWS_OUT))
    z.add_argument("--fix-out", default=str(DEFAULT_OUT), help="the 2 Dec before/after runs")
    z.add_argument("--print-chars", type=int, default=6000)
    z.set_defaults(fn=cmd_sizes)
    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
