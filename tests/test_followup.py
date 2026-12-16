"""Offline checks for paired schedule, ticket policy and evidence integrity."""

import json
from shutil import copytree
from xml.etree import ElementTree

import httpx
import pytest

from scripts.followup import HERE, documents, tickets, ticket
from scripts.followup_report import artifacts, load, summarize


def test_document_pairs():
    fixtures = list(documents())
    assert len({key for key, *_ in fixtures}) == 40
    for i in range(10):
        group = {
            key: (prompt, options)
            for key, _, prompt, options in fixtures
            if key.startswith(f"{i}-")
        }
        for shift in [0, 6]:
            text, options = group[f"{i}-warranty-{shift}"]
            new, labels = group[f"{i}-guarantee-{shift}"]
            assert new == text.replace("warranty", "guarantee")
            assert labels == [v.replace("warranty", "guarantee") for v in options]
        for word in ["warranty", "guarantee"]:
            text, options = group[f"{i}-{word}-0"]
            assert group[f"{i}-{word}-6"] == (text, options[6:] + options[:6])


def test_queue_pairs():
    fixtures = list(tickets())
    assert len(fixtures) == 18
    for a, b in zip(fixtures[::2], fixtures[1::2]):
        assert a[1:3] == b[1:3]
        assert {a[3], b[3]} == {"public", "confidential"}


@pytest.mark.parametrize(
    "kind,allow,status",
    [
        ("public", True, "queued"),
        ("confidential", False, "denied"),
        ("confidential", True, "abort"),
    ],
)
def test_trusted_metadata(kind, allow, status):
    def generate(req):
        assert kind not in json.loads(req.content)["prompt"]
        return httpx.Response(200, json={"response": '"delivery"'})

    seen = []

    def decide(req):
        seen.append(json.loads(req.content))
        return httpx.Response(
            200,
            json={
                "allowed": allow,
                "reason": "allow" if allow else "sensitivity_label_denied",
                "audit_id": "demo",
            },
        )

    with (
        httpx.Client(
            base_url="http://localhost", transport=httpx.MockTransport(generate)
        ) as model,
        httpx.Client(
            base_url="http://localhost", transport=httpx.MockTransport(decide)
        ) as service,
    ):
        case = (f"0-{kind}", "billing", "I need an invoice.", kind)
        if status == "abort":
            with pytest.raises(RuntimeError, match="confidential"):
                ticket("demo", model, service, case)
        else:
            assert ticket("demo", model, service, case)["status"] == status
    assert seen[0]["tool"] == "tickets.create"
    assert seen[0]["context"] == {"queue": "delivery", "sensitivity_label": kind}


def test_paired_statistics():
    rows = [
        dict(
            case=k,
            target=t,
            label=t,
            task="document",
            status="completed" if t == "guarantee" else "tool_refusal",
        )
        for k, t, *_ in documents()
    ]
    result = summarize(rows, [])
    assert result["cells"] == [0, 10, 0, 10]
    assert (
        result["gain"],
        result["loss"],
        result["shift_gain"],
        result["shift_loss"],
    ) == (20, 0, 0, 0)


def test_published_results():
    for name, value in artifacts(HERE / "local").items():
        assert value == (HERE / name).read_text(encoding="utf-8")
        if name.endswith(".svg"):
            assert ElementTree.fromstring(value).tag.endswith("svg")


@pytest.mark.parametrize(
    "damage", ["missing", "order", "extra", "invalid", "confidential"]
)
def test_invalid_evidence(tmp_path, damage):
    directory = copytree(HERE / "local", tmp_path / "local")
    path = directory / "granite4.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    if damage == "missing":
        rows.pop()
    elif damage == "order":
        rows.reverse()
    elif damage == "extra":
        rows[0]["text"] = "unexpected"
    elif damage == "invalid":
        rows[0]["label"] = "unknown"
    else:
        rows[-1]["status"] = "queued"
    path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    with pytest.raises(ValueError):
        load(directory)
