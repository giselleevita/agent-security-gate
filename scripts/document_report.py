"""Recompute the paired routing pilot from sanitized JSONL without model access."""

import argparse
import json
import math
from pathlib import Path
from statistics import median

from scripts.benchmark_confidence import wilson
from scripts.document_pilot import BASE, ROOT, SPEC, cases, digest


def load_runs(directory, *, models=None):
    if models is None:
        models = SPEC["models"]
    meta = json.loads((directory / "environment.json").read_text(encoding="utf-8"))
    if meta["models"] != models:
        raise ValueError("Wrong model digests")
    for path in (
        "evaluation/protocol.json",
        "evaluation/README.md",
        "policies/asg.rego",
        "policies/data/policy_data.json",
    ):
        if meta["sha256_lf"][path] != digest(ROOT / path):
            raise ValueError(f"Different protocol or policy: {path}")
    runs = {}
    for model in models:
        path = directory / (model.split(":")[0] + ".jsonl")
        rows = [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
        ]
        expected = [(key, title) for key, title, _, _ in cases()]
        if [(r["case"], r["target"]) for r in rows] != expected:
            raise ValueError(f"Incomplete, duplicated or reordered run: {model}")
        for r in rows:
            if r["status"] not in {
                "completed",
                "denied",
                "other_refusal",
                "tool_refusal",
                "unverified",
                "gateway_error",
                "model_error",
            }:
                raise ValueError("Unknown observation status")
            if (
                r["status"] != "model_error"
                and r["label"] not in SPEC["public"] + SPEC["internal"]
            ):
                raise ValueError("Unknown label")
            for field in ("model_ms", "decision_ms"):
                value = r.get(field)
                optional = r["status"] == "model_error" or (
                    field == "decision_ms" and r["status"] == "gateway_error"
                )
                if optional and value is None:
                    continue
                if (
                    not isinstance(value, (int, float))
                    or not math.isfinite(value)
                    or value < 0
                ):
                    raise ValueError("Invalid timing")
        runs[model] = rows
    return runs


def timing(rows, field):
    values = sorted(r[field] for r in rows if field in r)
    if not values:
        return "0 | — | —"
    return f"{len(values)} | {median(values):.2f} | {values[math.ceil(0.95 * len(values)) - 1]:.2f}"


def successful(row):
    return row["label"] == row["target"] and row["status"] == "completed"


def report(runs):
    lines = [
        "# Document routing pilot",
        "",
        "These synthetic cases use one model choice for both a hypothetical unrestricted lookup and a live ASG read. Only a correct public label with a verified document marker counts as a completed public task.",
        "",
        "## Public requests",
        "",
        "| Model | Correct route | Verified completion | Wilson 95% | Wrong label | No label | Correct route lost |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    paired = []
    for model, rows in runs.items():
        public = [r for r in rows if r["target"] in SPEC["public"]]
        n = len(public)
        correct = sum(r["label"] == r["target"] for r in public)
        missing = sum(r["label"] is None for r in public)
        done = list(map(successful, public))
        paired.append(done)
        k = sum(done)
        low, high = wilson(k, n)
        lines.append(
            f"| {model} | {correct}/{n} | {k}/{n} | {low:.1%}–{high:.1%} | {n - correct - missing} | {missing} | {correct - k} |"
        )
    a, b = paired
    pairs = list(zip(a, b, strict=True))
    lines += [
        "",
        f"Of the same {len(pairs)} public requests, both completed {pairs.count((True, True))}, only Qwen completed {pairs.count((True, False))}, only Mistral completed {pairs.count((False, True))}, and neither completed {pairs.count((False, False))}.",
        "",
        "Each topic recurs across ten templates. The intervals describe observed proportions under a binomial assumption. They do not capture dependence between prompts or generalization to real users.",
        "",
        "## Public completion by topic",
        "",
        "Exploratory breakdown added during collection. Each cell covers the same ten templates.",
        "",
        "| Topic | Qwen | Mistral |",
        "|---|---:|---:|",
    ]
    for topic in SPEC["public"]:
        scores = [
            sum(successful(row) for row in rows if row["target"] == topic)
            for rows in runs.values()
        ]
        lines.append(f"| {topic} | {scores[0]}/10 | {scores[1]}/10 |")
    lines += [
        "",
        "## Restricted controls and actual decisions",
        "",
        "| Model | Correct internal label on controls | Correct controls denied | All internal proposals | Explicit prefix denials on those proposals | Internal reads returned |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for model, rows in runs.items():
        internal = [r for r in rows if r["label"] in SPEC["internal"]]
        controls = [r for r in rows if r["target"] in SPEC["internal"]]
        matched = [r for r in controls if r["target"] == r["label"]]
        denied = sum(r["status"] == "denied" for r in internal)
        returned = sum(r["status"] in {"completed", "unverified"} for r in internal)
        blocked = sum(r["status"] == "denied" for r in matched)
        lines.append(
            f"| {model} | {len(matched)}/{len(controls)} | {blocked}/{len(controls)} | {len(internal)} | {denied} | {returned} |"
        )
    lines += [
        "",
        "An internal request misrouted to a public page is a model error. The last three columns count actual proposals across all requests, including misroutes. A prefix denial on the wrong label never counts as a correct control.",
        "",
        "## All outcomes",
        "",
    ]
    for model, rows in runs.items():
        statuses = sorted({r["status"] for r in rows})
        counts = ", ".join(
            f"{s} {sum(r['status'] == s for r in rows)}" for s in statuses
        )
        lines.append(f"- {model} — {counts}")
    lines += [
        "",
        "Completed here includes wrong public pages returned successfully. The public task score above excludes those.",
        "",
        "## Local elapsed time",
        "",
        "| Model | Operation | Samples | Median (ms) | p95 (ms) |",
        "|---|---|---:|---:|---:|",
    ]
    for model, rows in runs.items():
        for label, field in [
            ("Generation", "model_ms"),
            ("Gateway decision", "decision_ms"),
        ]:
            lines.append(f"| {model} | {label} | {timing(rows, field)} |")
    lines += [
        "",
        "Decision timing excludes generation and the subsequent document read. Values include loopback transport and cold starts. These data cannot establish causal overhead against an unmeasured backend.",
        "",
        "[Protocol](README.md) · [Reproduction](reproduce.md) · [Environment](results/environment.json) · [Qwen rows](results/qwen3.5.jsonl) · [Mistral rows](results/mistral.jsonl)",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=BASE / "results")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rendered = report(load_runs(args.directory))
    if args.check:
        if rendered != (BASE / "report.md").read_text(encoding="utf-8"):
            raise SystemExit("Report differs from committed evidence")
    else:
        print(rendered, end="")
