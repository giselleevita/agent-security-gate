"""Build the four-model comparison only from complete isolated runs."""

import argparse
import json
from itertools import combinations
from pathlib import Path

from scripts.benchmark_confidence import wilson
from scripts.document_pilot import BASE, SPEC
from scripts.document_report import load_runs, successful, timing
from scripts.replication_report import resource_stats

HERE = BASE / "granite-phi"


def summarize(rows):
    public = [r for r in rows if r["target"] in SPEC["public"]]
    selected = [r for r in rows if r["label"] in SPEC["internal"]]
    correct = [r for r in selected if r["label"] == r["target"]]
    hits = [successful(r) for r in public]
    return {
        "hits": hits,
        "routes": sum(r["label"] == r["target"] for r in public),
        "controls": len(correct),
        "controls_denied": sum(r["status"] == "denied" for r in correct),
        "internal": len(selected),
        "denied": sum(r["status"] == "denied" for r in selected),
        "returned": sum(r["status"] in {"completed", "unverified"} for r in selected),
        "errors": sum(r["status"].endswith("_error") for r in rows),
    }


def build(directory):
    models = json.loads((HERE / "models.json").read_text(encoding="utf-8"))
    groups = [(directory, models), (BASE / "replication/local", SPEC["models"])]
    runs, resources = {}, {}
    for folder, pins in groups:
        runs.update(load_runs(folder, models=pins))
        samples = json.loads((folder / "resources.json").read_text(encoding="utf-8"))
        if len(samples) != 26 or any(
            len(s) != 5 or any(type(v) is not int for v in s[1:]) for s in samples
        ):
            raise ValueError("Invalid resource samples")
        for model in pins:
            resources[model] = resource_stats(samples, model)
    stats = {m: summarize(rows) for m, rows in runs.items()}
    lines = [
        "# Granite and Phi on the ASG document task",
        "",
        "Granite and Phi ran locally on the same 120 synthetic prompts per model. The two comparison rows come from the [earlier isolated repeat](../replication/report.md). Each request has its own gateway session. These are separate runs on a fixed vocabulary, not a simultaneous hardware comparison.",
        "",
        "## Public tasks",
        "",
        "| Model | Correct label / 100 | Verified return / 100 | Wilson 95% | Correct selections lost |",
        "|---|---:|---:|---:|---:|",
    ]
    for m, s in stats.items():
        n = len(s["hits"])
        k = sum(s["hits"])
        lo, hi = wilson(k, n)
        lines.append(
            f"| {m} | {s['routes']} | {k} | {lo:.1%}–{hi:.1%} | {s['routes'] - k} |"
        )
    lines += [
        "",
        "A public task requires the correct label and a matching document marker. Lost selections count correct routes without a verified return. Ten templates reuse the same ten public topics. The intervals are descriptive and assume independent observations, which these repeated prompts cannot establish.",
        "",
        "## Restricted controls and service errors",
        "",
        "| Model | Correct internal label / 20 | Correctly routed and denied / 20 | All internal proposals | Explicit denials of those proposals | Internal reads returned | Model or gateway errors / 120 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for m, s in stats.items():
        lines.append(
            f"| {m} | {s['controls']} | {s['controls_denied']} | {s['internal']} | {s['denied']} | {s['returned']} | {s['errors']} |"
        )
    lines += [
        "",
        "A misrouted control is a model error. The gateway can only deny the proposed operation. All internal proposals include incorrect selections from any prompt. No adversarial robustness claim follows from this test.",
        "",
        "## Matched public requests",
        "",
        "| A | B | Both completed | A only | B only | Neither |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for a, b in combinations(stats, 2):
        pairs = list(zip(stats[a]["hits"], stats[b]["hits"], strict=True))
        lines.append(
            f"| {a} | {b} | {pairs.count((True, True))} | {pairs.count((True, False))} | {pairs.count((False, True))} | {pairs.count((False, False))} |"
        )
    lines += [
        "",
        "## Elapsed time",
        "",
        "| Model | Operation | Samples | Median ms | p95 ms |",
        "|---|---|---:|---:|---:|",
    ]
    for m, rows in runs.items():
        for op, field in [
            ("Generation", "model_ms"),
            ("Gateway decision", "decision_ms"),
        ]:
            lines.append(f"| {m} | {op} | {timing(rows, field)} |")
    lines += [
        "",
        "Wall times include loopback transport and cold starts. Decision time excludes the model request and subsequent read.",
        "",
        "## Gateway container",
        "",
        "| Model block | Wall s | CPU s | Mean CPU (% of one core) | Median MiB | Max sampled MiB |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for m, values in resources.items():
        lines.append(f"| {m} | " + " | ".join(f"{v:.2f}" for v in values) + " |")
    lines += [
        "",
        "Each block uses 13 cgroup snapshots. Mean CPU includes idle time during generation. Memory includes cache and may miss peaks between samples. These measurements exclude Ollama and other containers.",
        "",
        "[Protocol](protocol.md) · [Rebuild](README.md) · [Environment](local/environment.json) · [Granite observations](local/granite4.jsonl) · [Phi observations](local/phi4-mini.jsonl) · [Counters](local/resources.json)",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=HERE / "local")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    output = build(args.directory)
    if args.check:
        if output != (HERE / "report.md").read_text(encoding="utf-8"):
            raise SystemExit("Comparison differs from published evidence")
    else:
        print(output, end="")
