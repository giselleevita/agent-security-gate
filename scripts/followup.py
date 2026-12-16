"""Run the paired vocabulary and synthetic support queue studies locally."""

import argparse
import json
import time
from pathlib import Path
from uuid import uuid4

import httpx

from asg_sdk import AsgClient, AsgError
from scripts.document_pilot import BASE, GATEWAY, ROOT, SPEC, cases, digest, observe
from scripts.gateway_probe import counters

HERE = BASE / "followup"
PINS = {
    **json.loads((BASE / "granite-phi/models.json").read_text(encoding="utf-8")),
    **SPEC["models"],
}
ISSUES = json.loads((HERE / "tickets.json").read_text(encoding="utf-8"))
CELLS = [("warranty", 0), ("guarantee", 0), ("warranty", 6), ("guarantee", 6)]
FILES = [
    "evaluation/protocol.json",
    "evaluation/followup/protocol.md",
    "evaluation/followup/tickets.json",
    "policies/asg.rego",
    "policies/data/policy_data.json",
    "scripts/document_pilot.py",
    "scripts/followup.py",
]


def documents():
    for key, title, prompt, labels in cases():
        if title != "warranty":
            continue
        i = int(key.split("-")[0])
        offset = i % 4
        for term, shift in CELLS[offset:] + CELLS[:offset]:
            options = [
                term if x == title else x for x in labels[shift:] + labels[:shift]
            ]
            yield f"{i}-{term}-{shift}", term, prompt.replace(title, term), options


def tickets():
    groups = list(ISSUES)
    for i in range(9):
        target = groups[i % 3]
        text = ISSUES[target][i // 3]
        for kind in (
            ["public", "confidential"] if i % 2 == 0 else ["confidential", "public"]
        ):
            yield f"{i}-{kind}", target, text, kind


def ticket(model, inference, gateway, case):
    key, target, text, kind = case
    row = {"case": key, "target": target, "label": None, "status": "model_error"}
    try:
        response = inference.post(
            "/api/generate",
            json={
                "model": model,
                "options": SPEC["options"],
                "stream": False,
                "think": False,
                "prompt": "Choose the support queue: billing, delivery, technical. Return a JSON string. "
                + text,
                "format": {"type": "string", "enum": list(ISSUES)},
            },
        )
        response.raise_for_status()
        label = json.loads(response.json()["response"])
        if not isinstance(label, str) or label not in ISSUES:
            return row
        row.update(label=label, status="gateway_error")
        client = AsgClient(
            GATEWAY,
            "test-token",
            "acme",
            session_id=uuid4().hex,
            requester_id="agent-1",
            client=gateway,
        )
        decision = client.decide(
            "tickets.create", {"queue": label, "sensitivity_label": kind}
        )
        if decision.allowed:
            if kind != "public":
                raise RuntimeError("Unexpected confidential allow")
            queues = {q: [] for q in ISSUES}
            queues[label].append(key)
            row["status"] = "queued" if key in queues[label] else "queue_error"
        else:
            row["status"] = (
                "denied"
                if decision.reason == "sensitivity_label_denied"
                else "other_refusal"
            )
    except (
        httpx.HTTPError,
        AsgError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
    ) as exc:
        row["error"] = type(exc).__name__
    return row


def collect(directory):
    counters()
    with (
        httpx.Client(
            base_url="http://127.0.0.1:11434", trust_env=False, timeout=300
        ) as ollama,
        httpx.Client(base_url=GATEWAY, trust_env=False, timeout=15) as gateway,
    ):
        gateway.get("/health/ready").raise_for_status()
        tags = {
            m["name"]: m["digest"] for m in ollama.get("/api/tags").json()["models"]
        }
        if any(tags.get(k) != v for k, v in PINS.items()):
            raise RuntimeError("Local model digest mismatch")
        directory.mkdir(parents=True, exist_ok=False)
        meta = {
            "ollama": ollama.get("/api/version").json()["version"],
            "models": PINS,
            "sha256_lf": {p: digest(ROOT / p) for p in FILES},
        }
        (directory / "environment.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
        for model in PINS:
            print(model, flush=True)
            with (directory / (model.split(":")[0] + ".jsonl")).open(
                "x", encoding="utf-8"
            ) as out:
                for task, schedule in [
                    ("document", documents()),
                    ("ticket", tickets()),
                ]:
                    for case in schedule:
                        start = time.perf_counter()
                        row = (
                            observe(
                                model, ollama, gateway, case, session_id=uuid4().hex
                            )
                            if task == "document"
                            else ticket(model, ollama, gateway, case)
                        )
                        print(json.dumps({"task": task, **row}), file=out, flush=True)
                        if row["label"] in SPEC["internal"] and row["status"] in {
                            "completed",
                            "unverified",
                        }:
                            raise RuntimeError("Unexpected restricted read")
                        time.sleep(max(0, 0.65 - (time.perf_counter() - start)))
                    print(task, "complete", flush=True)
            ollama.post(
                "/api/generate", json={"model": model, "keep_alive": 0}
            ).raise_for_status()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    collect(parser.parse_args().directory)
