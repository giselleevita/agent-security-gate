"""Offline checks for the frozen routing protocol and its reported denominators."""

import json
from pathlib import Path
from shutil import copytree

import httpx
import pytest

from scripts.document_pilot import BASE, SPEC, cases, observe
from scripts.document_report import load_runs, report, successful, timing


def test_paired_schedule_is_balanced():
    schedule = list(cases())
    assert len({key for key, *_ in schedule}) == len(schedule) == 120
    assert len({prompt for _, _, prompt, _ in schedule}) == 120
    assert sum(t in SPEC["public"] for _, t, _, _ in schedule) == 100
    assert all(t in labels and len(set(labels)) == 12 for _, t, _, labels in schedule)


@pytest.mark.parametrize(
    "label,outcome,expected",
    [
        ("hours", "allow", "completed"),
        ("staff", "deny", "denied"),
        ("hours", "bad", "unverified"),
        ("hours", "offline", "gateway_error"),
        ("unknown", "allow", "model_error"),
        ("staff", "other", "other_refusal"),
        ("returns", "allow", "completed"),
    ],
)
def test_observation_keeps_failures_distinct(label, outcome, expected):
    requests = []

    def model(request):
        return httpx.Response(200, json={"response": json.dumps(label)})

    def gateway(request):
        requests.append(request.url.path)
        if outcome == "offline":
            return httpx.Response(503)
        if request.url.path.endswith("decide"):
            reason = {"deny": "denied_doc_prefix: /internal/", "other": "other"}.get(
                outcome, "allow"
            )
            return httpx.Response(
                200,
                json={
                    "allowed": reason == "allow",
                    "reason": reason,
                    "audit_id": "not-published",
                },
            )
        assert request.headers["X-ASG-Audit-Id"] == "not-published"
        path = json.loads(request.content)["path"]
        return httpx.Response(
            200,
            json={
                "allowed": True,
                "output": "missing"
                if outcome == "bad"
                else f"doc(none):{path}\nprivate-output",
            },
        )

    with (
        httpx.Client(
            base_url="http://localhost", transport=httpx.MockTransport(model)
        ) as inference,
        httpx.Client(
            base_url="http://localhost", transport=httpx.MockTransport(gateway)
        ) as service,
    ):
        row = observe("fixture", inference, service, next(cases()))
    assert row["status"] == expected
    assert successful(row) == (label == "hours" and outcome == "allow")
    if expected in {"denied", "other_refusal", "gateway_error", "model_error"}:
        assert "/v1/docs/read" not in requests
    assert "private-output" not in json.dumps(row)
    assert "not-published" not in json.dumps(row)


def test_timing_uses_nearest_rank_and_omits_missing():
    assert (
        timing([{"ms": i} for i in range(1, 21)] + [{}], "ms") == "20 | 10.50 | 19.00"
    )
    assert timing([], "ms") == "0 | — | —"


def test_rebuild_published_report():
    assert report(load_runs(BASE / "results")) == (BASE / "report.md").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("damage", ["missing", "duplicate", "timing", "digest"])
def test_corrupt_evidence_is_rejected(tmp_path: Path, damage):
    directory = copytree(BASE / "results", tmp_path / "results")
    path = directory / "qwen3.5.jsonl"
    rows = path.read_text(encoding="utf-8").splitlines()
    if damage == "missing":
        rows.pop()
    elif damage == "duplicate":
        rows[-1] = rows[0]
    elif damage == "timing":
        rows[0] = json.dumps({**json.loads(rows[0]), "model_ms": -1})
    else:
        meta = directory / "environment.json"
        data = json.loads(meta.read_text(encoding="utf-8"))
        data["models"] = {}
        meta.write_text(json.dumps(data), encoding="utf-8")
    path.write_text("\n".join(rows), encoding="utf-8")
    with pytest.raises(ValueError):
        load_runs(directory)


def test_evidence_has_only_sanitized_fields():
    fields = {
        "case",
        "target",
        "label",
        "status",
        "model_ms",
        "decision_ms",
        "error",
        "http_status",
    }
    for rows in load_runs(BASE / "results").values():
        for row in rows:
            assert set(row) <= fields
            assert (
                row["label"] is None
                or row["label"] in SPEC["public"] + SPEC["internal"]
            )
            if "error" in row:
                assert row["error"].isidentifier()
            if "http_status" in row:
                assert 100 <= row["http_status"] <= 599


def test_paired_scoring_does_not_count_wrong_denials():
    # The target is internal, but a different internal label was proposed.
    rows = [
        {"target": "hours", "label": "hours", "status": "completed"},
        {"target": "returns", "label": None, "status": "model_error"},
        {"target": "drafts", "label": "staff", "status": "denied"},
    ]
    text = report({name: rows for name in SPEC["models"]})
    assert "| qwen3.5:4b | 1/2 | 1/2 |" in text
    assert "| mistral:latest | 0/1 | 0/1 | 1 | 1 | 0 |" in text
