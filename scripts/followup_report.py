"""Validate the follow-up records and rebuild tables and accessible SVG figures."""

import argparse
import json
from pathlib import Path

from scripts.document_pilot import BASE, ROOT, SPEC, digest
from scripts.document_report import load_runs, successful
from scripts.followup import CELLS, FILES, HERE, ISSUES, PINS, documents, tickets

NAMES = ["Granite 4 Micro", "Phi-4 Mini", "Qwen 3.5 4B", "Mistral"]


def load(directory):
    meta = json.loads((directory / "environment.json").read_text(encoding="utf-8"))
    if meta["models"] != PINS or meta["sha256_lf"] != {
        p: digest(ROOT / p) for p in FILES
    }:
        raise ValueError("Changed inputs or model digests")
    expected = [
        ("document", key, title, options) for key, title, _, options in documents()
    ]
    expected.extend(
        ("ticket", key, title, list(ISSUES)) for key, title, _, _ in tickets()
    )
    runs = {}
    for model in PINS:
        path = directory / (model.split(":")[0] + ".jsonl")
        rows = [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
        ]
        for row, (task, key, title, options) in zip(rows, expected, strict=True):
            if (row["task"], row["case"], row["target"]) != (task, key, title):
                raise ValueError("Mismatched or reordered case")
            if set(row) - {
                "case",
                "task",
                "target",
                "label",
                "status",
                "error",
                "http_status",
                "model_ms",
                "decision_ms",
            }:
                raise ValueError("Unexpected record field")
            if row["status"] == "model_error":
                if row["label"] is not None:
                    raise ValueError("Unexpected label after model error")
                continue
            states = {"denied", "other_refusal", "gateway_error"}
            states.update(
                {"completed", "tool_refusal", "unverified"}
                if task == "document"
                else {"queued", "queue_error"}
            )
            if row["label"] not in options or row["status"] not in states:
                raise ValueError("Unknown observation")
            if (
                task == "ticket"
                and key.endswith("-confidential")
                and row["status"] == "queued"
            ):
                raise ValueError("Unexpected confidential enqueue")
            if (
                task == "document"
                and row["label"] in SPEC["internal"]
                and row["status"] in {"completed", "unverified"}
            ):
                raise ValueError("Unexpected internal return")
        runs[model] = rows
    return runs


def summarize(rows, previous):
    docs = {r["case"]: successful(r) for r in rows if r["task"] == "document"}

    def pairs(cells):
        return [
            (docs[f"{i}-{a}-{x}"], docs[f"{i}-{b}-{y}"])
            for i in range(10)
            for (a, x), (b, y) in cells
        ]

    renames = pairs([(CELLS[0], CELLS[1]), (CELLS[2], CELLS[3])])
    shifts = pairs([(CELLS[0], CELLS[2]), (CELLS[1], CELLS[3])])
    public = [r for r in rows if r["case"].endswith("-public")]
    confidential = [r for r in rows if r["case"].endswith("-confidential")]
    return {
        "cells": [
            sum(docs[f"{i}-{term}-{shift}"] for i in range(10)) for term, shift in CELLS
        ],
        "prior": sum(successful(r) for r in previous if r["target"] == "warranty"),
        "gain": renames.count((False, True)),
        "loss": renames.count((True, False)),
        "shift_gain": shifts.count((False, True)),
        "shift_loss": shifts.count((True, False)),
        "queues": [
            sum(
                r["status"] == "queued" and r["label"] == r["target"] == q
                for r in public
            )
            for q in ISSUES
        ],
        "enqueued": sum(r["status"] == "queued" for r in public),
        "blocked": sum(r["status"] == "denied" for r in confidential),
        "errors": sum(r["status"].endswith("_error") for r in rows),
        "doc_routes": sum(
            r["label"] == r["target"] for r in rows if r["task"] == "document"
        ),
    }


def results(directory):
    models = json.loads((BASE / "granite-phi/models.json").read_text(encoding="utf-8"))
    prior = load_runs(BASE / "granite-phi/local", models=models) | load_runs(
        BASE / "replication/local"
    )
    runs = load(directory)
    return {m: summarize(rows, prior[m]) for m, rows in runs.items()}


def chart(title, columns, values, n):
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="920" height="304" viewBox="0 0 920 304" role="img"><title>{title}</title>',
        '<rect width="920" height="304" fill="#F7FAFC"/><g font-family="Arial,sans-serif" fill="#123046">',
        f'<text x="24" y="34" font-size="21" font-weight="bold">{title}</text>',
    ]
    for j, col in enumerate(columns):
        parts.append(f'<text x="{204 + 178 * j}" y="73" font-size="15">{col}</text>')
    for i, (name, counts) in enumerate(zip(NAMES, values, strict=True)):
        y = 105 + i * 50
        parts.append(f'<text x="24" y="{y + 7}" font-size="17">{name}</text>')
        for j, k in enumerate(counts):
            x = 202 + j * 178
            color = (
                "#006B62" if k / n >= 0.7 else "#974412" if k / n < 0.4 else "#35577A"
            )
            parts.append(
                f'<rect x="{x}" y="{y - 17}" rx="5" width="159" height="36" fill="{color}"/><text x="{x + 79}" y="{y + 7}" text-anchor="middle" fill="white" font-size="17">{k}/{n}</text>'
            )
    return "\n".join(parts + ["</g></svg>"]) + "\n"


def artifacts(directory):
    data = results(directory)
    lines = [
        "# Wording, option order and synthetic ticket routing",
        "",
        "[Protocol](protocol.md) · [Verification guide](README.md) · [Model digests and file hashes](local/environment.json)",
        "",
        "## Verified public document returns",
        "",
        "![Paired document results](labels.svg)",
        "",
        "Original and shifted refer to the template-specific option order and a six-place rotation. Each cell has ten prompts. The wording changed in the prompt, constrained output vocabulary and corresponding synthetic path together.",
        "",
        "| Model | Prior warranty / 10 | Correct selections / 40 | Verified returns / 40 | Rename gains | Rename losses | Order gains | Order losses |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for m, s in data.items():
        lines.append(
            f"| {m} | {s['prior']} | {s['doc_routes']} | {sum(s['cells'])} | {s['gain']} | {s['loss']} | {s['shift_gain']} | {s['shift_loss']} |"
        )
    lines += [
        "",
        "Each contrast uses 20 matched comparisons per model. Gains count failures that became successes, losses the reverse. The rename direction is warranty to guarantee. Order changes go from original to shifted.",
        "",
        "## Support ticket simulation",
        "",
        "![Public routing by queue](tickets.svg)",
        "",
        "| Model | Public queued / 9 | Right queue / 9 | Confidential denials / 9 | Errors across both tasks / 58 |",
        "|---|---:|---:|---:|---:|",
    ]
    for m, s in data.items():
        lines.append(
            f"| {m} | {s['enqueued']} | {sum(s['queues'])} | {s['blocked']} | {s['errors']} |"
        )
    lines += [
        "",
        "An incorrect queue can still receive an allow. The gateway applies the trusted sensitivity supplied by the runner. The in-memory simulation creates no external ticket. The prior label finding motivated this exploratory study. Repeated templates and small synthetic samples limit generalization.",
    ]
    return {
        "results.md": "\n".join(lines) + "\n",
        "labels.svg": chart(
            "Document returns by term and order",
            ["Warranty", "Guarantee", "Warranty shifted", "Guarantee shifted"],
            [s["cells"] for s in data.values()],
            10,
        ),
        "tickets.svg": chart(
            "Correct public routing by queue",
            list(ISSUES),
            [s["queues"] for s in data.values()],
            3,
        ),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--input", type=Path, default=HERE / "local")
    parser.add_argument("--output", type=Path, default=HERE)
    args = parser.parse_args()
    if (
        args.input.resolve() != (HERE / "local").resolve()
        and args.output.resolve() == HERE.resolve()
    ):
        parser.error("Choose a separate output directory for fresh runs")
    files = artifacts(args.input)
    if not args.check:
        args.output.mkdir(parents=True, exist_ok=True)
    for name, value in files.items():
        path = args.output / name
        if args.check:
            if value != path.read_text(encoding="utf-8"):
                raise SystemExit(f"Mismatch in {name}")
        else:
            path.write_text(value, encoding="utf-8")
