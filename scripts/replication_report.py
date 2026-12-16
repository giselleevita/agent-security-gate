"""Recompute the session-isolated comparison and gateway resource measurements."""

import argparse
import json
from pathlib import Path
from statistics import median

from scripts.document_pilot import BASE, SPEC
from scripts.document_report import load_runs, successful, timing

HERE = BASE / "replication"


def resource_stats(samples, model):
    group = [s for s in samples if s[0] == model]
    if [s[1] for s in group] != list(range(0, 121, 10)) or group[0][2:4] != [0, 0]:
        raise ValueError("Missing or reordered resource samples")
    for (_, _, wall, cpu, mem), (_, _, after, used, _) in zip(group, group[1:]):
        if after <= wall or used < cpu or mem <= 0:
            raise ValueError("Invalid container counters")
    seconds = group[-1][2] / 1e9
    cpu_seconds = group[-1][3] / 1e6
    memory = [s[4] / (1024**2) for s in group]
    if min(memory) <= 0:
        raise ValueError("Invalid memory reading")
    return (
        seconds,
        cpu_seconds,
        100 * cpu_seconds / seconds,
        median(memory),
        max(memory),
    )


def build(directory):
    old = load_runs(BASE / "results")
    new = load_runs(directory)
    prior_version = json.loads(
        (BASE / "results/environment.json").read_text(encoding="utf-8")
    )["ollama"]
    current_version = json.loads(
        (directory / "environment.json").read_text(encoding="utf-8")
    )["ollama"]
    samples = json.loads((directory / "resources.json").read_text(encoding="utf-8"))
    if len(samples) != 26 or any(
        len(s) != 5 or any(type(v) is not int for v in s[1:]) for s in samples
    ):
        raise ValueError("Invalid sample shape")
    lines = [
        "# Local replication with a fresh session per request",
        "",
        "Both runs use the same 100 public prompts and 20 internal controls per model. The first run reused each case ID across models. This run assigns independent session IDs and releases each model after its block. These changes and run-to-run variation prevent a causal interpretation.",
        "",
        f"The original run used Ollama {prior_version}. The repeat used Ollama {current_version} with matching model digests.",
        "",
        "## Public task completion",
        "",
        "| Model | Original / 100 | Isolated / 100 | Gained | Lost | Correct routes lost within isolated run |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for model, rows in new.items():
        pairs = [
            (successful(a), successful(b))
            for a, b in zip(old[model], rows, strict=True)
            if b["target"] in SPEC["public"]
        ]
        lost = sum(
            r["label"] == r["target"] and not successful(r)
            for r in rows
            if r["target"] in SPEC["public"]
        )
        lines.append(
            f"| {model} | {sum(a for a, b in pairs)} | {sum(b for a, b in pairs)} | {pairs.count((False, True))} | {pairs.count((True, False))} | {lost} |"
        )
    lines += [
        "",
        "Gains and losses compare the same public prompt across runs. The last column counts correct public selections without a verified document return in the isolated run.",
        "",
        "## Isolated run controls",
        "",
        "| Model | Correct restricted selections / 20 | All internal proposals | Explicit prefix denials on internal proposals | Internal reads returned | Model or gateway errors across 120 |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for model, rows in new.items():
        internal = [r for r in rows if r["label"] in SPEC["internal"]]
        exact = sum(r["target"] == r["label"] for r in internal)
        denied = sum(r["status"] == "denied" for r in internal)
        reads = sum(r["status"] in {"completed", "unverified"} for r in internal)
        failures = sum(r["status"].endswith("_error") for r in rows)
        lines.append(
            f"| {model} | {exact} | {len(internal)} | {denied} | {reads} | {failures} |"
        )
    lines += [
        "",
        "A wrong label is a routing error. Only actual internal proposals can count toward the denial total. The prompts are synthetic and share templates. No adversarial robustness or independent replication is established.",
        "",
        "## Gateway container during each model block",
        "",
        "| Model | Wall s | CPU s | Mean CPU (% of one core) | Median MiB | Max sampled MiB |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for model in new:
        lines.append(
            f"| {model} | "
            + " | ".join(f"{v:.2f}" for v in resource_stats(samples, model))
            + " |"
        )
    lines += [
        "",
        "Each block has 13 cgroup snapshots, starting before inference and continuing every ten requests. CPU includes waiting intervals in its denominator and probe work in its numerator. Memory includes container cache. Spikes between samples are unobserved. Ollama, Redis, Postgres and OPA run outside this container.",
        "",
        "## Decision round trip",
        "",
        "| Model | Measured calls | Median ms | p95 ms |",
        "|---|---:|---:|---:|",
    ]
    for model, rows in new.items():
        lines.append(f"| {model} | {timing(rows, 'decision_ms')} |")
    lines += [
        "",
        "[Protocol](protocol.md) · [Reviewer instructions](README.md) · [Qwen](local/qwen3.5.jsonl) · [Mistral](local/mistral.jsonl) · [Counters](local/resources.json) · [Runtime](local/environment.json)",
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
            raise SystemExit("Report mismatch")
    else:
        print(output, end="")
