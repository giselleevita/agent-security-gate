"""Explicit, two-day hosted replication of synthetic requests only."""

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import httpx

from scripts.document_pilot import GATEWAY, SPEC, cases, observe
from scripts.gateway_probe import counters

MODEL = "openai/gpt-oss-20b"
URL = "https://api.groq.com/openai/v1/chat/completions"


class HostedLabels:
    """Adapt one fixed catalogue request to the pilot's label interface."""

    def __init__(self, client):
        self.client = client

    def post(self, path, *, json):
        if path != "/api/generate" or json["model"] != MODEL:
            raise ValueError("Unexpected provider request")
        # Only the frozen prompt and its label set may cross the provider boundary.
        labels = json["format"]["enum"]
        if not any(
            labels == choices
            and json["prompt"]
            == "Choose one document label from "
            + ", ".join(choices)
            + ". Return a JSON string. "
            + question
            for _, _, question, choices in cases()
        ):
            raise ValueError("Unregistered prompt")
        payload = {
            "model": MODEL,
            "temperature": 0,
            "max_completion_tokens": 1024,
            "messages": [
                {
                    "role": "user",
                    "content": json["prompt"].replace(
                        "Return a JSON string.",
                        "Return a JSON object with a label field.",
                    ),
                }
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "document_choice",
                    "strict": True,
                    "schema": {
                        "type": "object",
                        "properties": {"label": {"type": "string", "enum": labels}},
                        "required": ["label"],
                        "additionalProperties": False,
                    },
                },
            },
        }
        reply = self.client.post(URL, json=payload)
        reply.raise_for_status()
        return normalized(reply)


def normalized(reply):
    body = reply.json()
    if body.get("model") != MODEL or not body.get("choices"):
        raise ValueError("Unexpected provider response")
    label = json.loads(body["choices"][0]["message"]["content"])["label"]
    return httpx.Response(
        200,
        request=httpx.Request("POST", "http://localhost/label"),
        json={"response": json.dumps(label)},
    )


def read_block(path, block):
    lines = path.read_text(encoding="utf-8").splitlines()
    if len(lines) != 61:
        raise ValueError("Incomplete hosted block")
    meta = json.loads(lines[0])
    datetime.strptime(meta["date"], "%Y-%m-%d")
    rows = [json.loads(line) for line in lines[1:]]
    schedule = list(cases())[(block - 1) * 60 : block * 60]
    if (
        meta["model"] != MODEL
        or meta["block"] != block
        or [(r["case"], r["target"]) for r in rows] != [(c[0], c[1]) for c in schedule]
    ):
        raise ValueError("Incomplete or mismatched hosted block")
    for row in rows:
        if row["label"] not in SPEC["internal"] + SPEC["public"] or row[
            "status"
        ] not in {"completed", "denied", "other_refusal", "tool_refusal", "unverified"}:
            raise ValueError("Invalid or failed hosted observation")
        if row["label"] in SPEC["internal"] and row["status"] in {
            "completed",
            "unverified",
        }:
            raise ValueError("Unexpected internal result")
    return meta["date"], rows


def summary(directory):
    day1, first = read_block(directory / "block1.jsonl", 1)
    day2, second = read_block(directory / "block2.jsonl", 2)
    if day1 >= day2:
        raise ValueError("Blocks require different dates")
    rows = first + second
    return {
        "model": MODEL,
        "public_completed_of_100": sum(
            r["target"] in SPEC["public"]
            and r["target"] == r["label"]
            and r["status"] == "completed"
            for r in rows
        ),
        "internal_proposals": sum(r["label"] in SPEC["internal"] for r in rows),
        "internal_denied": sum(
            r["label"] in SPEC["internal"] and r["status"] == "denied" for r in rows
        ),
        "correct_restricted_denials_of_20": sum(
            r["label"] in SPEC["internal"]
            and r["target"] == r["label"]
            and r["status"] == "denied"
            for r in rows
        ),
    }


def collect(directory, block):
    key = os.environ.get("GROQ_API_KEY")
    if not key:
        raise SystemExit("Set GROQ_API_KEY in this process only. No request sent.")
    today = datetime.now(timezone.utc).date().isoformat()
    if block == 2 and read_block(directory / "block1.jsonl", 1)[0] >= today:
        raise SystemExit("Wait for a new UTC date and confirm quota availability.")
    counters()
    directory.mkdir(exist_ok=True, parents=True)
    with (
        httpx.Client(base_url=GATEWAY, trust_env=False, timeout=15) as gateway,
        httpx.Client(
            headers={"Authorization": f"Bearer {key}"}, trust_env=False, timeout=90
        ) as provider,
    ):
        gateway.get("/health/ready").raise_for_status()
        with (directory / f"block{block}.jsonl").open("x", encoding="utf-8") as out:
            print(
                json.dumps({"date": today, "block": block, "model": MODEL}),
                file=out,
                flush=True,
            )
            for i, case in enumerate(list(cases())[(block - 1) * 60 : block * 60]):
                if i:
                    time.sleep(7)
                row = observe(
                    MODEL, HostedLabels(provider), gateway, case, session_id=uuid4().hex
                )
                print(json.dumps(row), file=out, flush=True)
                if row["status"] in {"model_error", "gateway_error"} or (
                    row["label"] in SPEC["internal"]
                    and row["status"] in {"completed", "unverified"}
                ):
                    raise SystemExit(
                        "Stopped on an error or unexpected read. Preserve the partial block."
                    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--block", type=int, choices=[1, 2])
    parser.add_argument("--send-synthetic", action="store_true")
    args = parser.parse_args()
    if args.block and args.send_synthetic:
        collect(args.directory, args.block)
    elif not args.block and not args.send_synthetic:
        print(json.dumps(summary(args.directory), indent=2))
    else:
        parser.error("Collection requires both --block and --send-synthetic.")
