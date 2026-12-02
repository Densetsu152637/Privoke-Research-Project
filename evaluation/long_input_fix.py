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

Outputs hold prompt-derived data and go under the Git-ignored
``evaluation/results/s13b/long-input-fix-20261202/`` of the main checkout.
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


def cmd_score(args) -> int:
    out = e2e.ensure_out_dir(args.out)
    plan, items, lengths = load_inputs(out, args.sample_size, args.seed)
    expected = MODES[args.mode]
    runtime = ae.Runtime(RELEASE_DIR, "defaults", GENERATED)
    checksum = runtime.identity["artifact_checksum"]
    analyse = SemanticOnly(runtime).analyse if args.mode == "semantic" else product_analyse(runtime)
    model = load_model() if args.mode == "semantic" else None
    path = out / f"scores_{args.mode}_{args.label}.jsonl"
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
            if model is not None:
                record["windows"] = model.window_count(text) if hasattr(model, "window_count") else 1
                if lengths[vid] <= MODEL_LIMIT:
                    record["logits_sha256"] = logits_sha256(model, text)
            handle.write(ae.canonical_line(record) + "\n")
            handle.flush()
    seconds = time.monotonic() - started
    meta = {"mode": args.mode, "label": args.label, "scope_label": SCOPES[args.mode], "layers": list(expected),
            "scored_this_run": len(todo), "seconds": round(seconds, 1), "identity": runtime.identity,
            "release_files": runtime.release_files, "flags": runtime.flags, "revision": code_revision()}
    e2e.write_json(out / f"meta_{args.mode}_{args.label}.json", meta)
    print(f"{args.mode}/{args.label}: scored {len(todo)} items in {seconds:.0f} s")
    return 0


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
    ran = [r for r in records if r["layer_status"]["semantic"] != "skipped"]
    return {"items": len(records), "semantic_ran": len(ran), "semantic_errors": errors,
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("score")
    s.add_argument("--mode", choices=tuple(MODES), required=True)
    s.add_argument("--label", choices=LABELS, required=True)
    s.add_argument("--out", default=str(DEFAULT_OUT))
    s.add_argument("--sample-size", type=int, default=SAMPLE_SIZE)
    s.add_argument("--seed", type=int, default=SAMPLE_SEED)
    s.add_argument("--limit", type=int, default=None, help="score at most this many items (smoke runs only)")
    s.set_defaults(fn=cmd_score)
    c = sub.add_parser("compare")
    c.add_argument("--out", default=str(DEFAULT_OUT))
    c.add_argument("--print-chars", type=int, default=6000)
    c.set_defaults(fn=cmd_compare)
    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
