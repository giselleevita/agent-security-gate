"""Offline regression checks for local isolation, probe math and hosted routing."""

import json
from unittest.mock import Mock

import httpx
import pytest

from scripts import gateway_probe, hosted_labels as hosted
from scripts.document_pilot import SPEC, cases, observe
from scripts.replication_report import HERE, build, resource_stats


def test_isolated_schedule(tmp_path, monkeypatch):
    seen = []

    def record(model, inference, gateway, case, *, session_id):
        seen.append(session_id)
        return {"label": None, "status": "model_error"}

    monkeypatch.setattr(gateway_probe, "counters", lambda: (0, 0, 1))
    monkeypatch.setattr(gateway_probe.time, "sleep", lambda delay: None)
    gateway_probe.run_blocks(tmp_path, Mock(), None, record, cases, SPEC)
    assert len(seen) == len(set(seen)) == 240


def test_gateway_and_provider_are_separate():
    sent = []

    def provider(request):
        assert str(request.url) == hosted.URL
        body = json.loads(request.content)
        assert body["model"] == hosted.MODEL
        assert body["response_format"]["json_schema"]["strict"]
        assert b"session-fixture" not in request.content
        assert b"test-token" not in request.content
        return httpx.Response(
            200,
            json={
                "model": hosted.MODEL,
                "choices": [{"message": {"content": json.dumps({"label": "staff"})}}],
            },
        )

    def local(request):
        sent.append(json.loads(request.content)["session_id"])
        assert "provider-only" not in request.headers["Authorization"]
        return httpx.Response(
            200,
            json={"allowed": False, "reason": "denied_doc_prefix", "audit_id": "demo"},
        )

    with (
        httpx.Client(
            transport=httpx.MockTransport(provider),
            headers={"Authorization": "provider-only"},
        ) as cloud,
        httpx.Client(
            transport=httpx.MockTransport(local), base_url="http://localhost"
        ) as gateway,
    ):
        row = observe(
            hosted.MODEL,
            hosted.HostedLabels(cloud),
            gateway,
            next(cases()),
            session_id="session-fixture",
        )
    assert sent == ["session-fixture"]
    assert row["status"] == "denied"


def test_reject_unregistered_prompt():
    client = Mock()
    with pytest.raises(ValueError, match="Unregistered"):
        hosted.HostedLabels(client).post(
            "/api/generate",
            json={
                "model": hosted.MODEL,
                "format": {"enum": next(cases())[3]},
                "prompt": "outside fixture",
            },
        )
    client.post.assert_not_called()


def test_no_credentials_no_collection(tmp_path, monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="No request"):
        hosted.collect(tmp_path, 1)
    assert not list(tmp_path.iterdir())


def test_hosted_blocks_keep_order_and_require_two_days(tmp_path):
    schedule = list(cases())
    for block in (1, 2):
        meta = {"model": hosted.MODEL, "date": "2026-12-16", "block": block}
        rows = [
            {
                "target": t,
                "case": key,
                "status": "completed" if t in SPEC["public"] else "denied",
                "label": t,
            }
            for key, t, _, _ in schedule[(block - 1) * 60 : block * 60]
        ]
        path = tmp_path / f"block{block}.jsonl"
        path.write_text("\n".join(map(json.dumps, [meta, *rows])), encoding="utf-8")
    with pytest.raises(ValueError, match="different dates"):
        hosted.summary(tmp_path)
    path.write_text(
        path.read_text(encoding="utf-8").replace("2026-12-16", "2026-12-17"),
        encoding="utf-8",
    )
    assert hosted.summary(tmp_path)["public_completed_of_100"] == 100
    assert hosted.summary(tmp_path)["internal_denied"] == 20
    path.write_text(path.read_text(encoding="utf-8").splitlines()[0], encoding="utf-8")
    with pytest.raises(ValueError, match="Incomplete"):
        hosted.summary(tmp_path)


def test_cgroup_units_and_missing_samples():
    samples = [
        ["m", i * 10, i * 10**9, i * 250000, (i + 1) * 1024**2] for i in range(13)
    ]
    assert resource_stats(samples, "m") == pytest.approx((12, 3, 25, 7, 13))
    with pytest.raises(ValueError):
        resource_stats(samples[:-1], "m")
    samples[3][2] = 0
    with pytest.raises(ValueError):
        resource_stats(samples, "m")


def test_replication_report_and_sanitized_fields():
    assert build(HERE / "local") == (HERE / "report.md").read_text(encoding="utf-8")
    for path in (HERE / "local").glob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            assert set(json.loads(line)) <= {
                "case",
                "target",
                "label",
                "status",
                "decision_ms",
                "model_ms",
                "error",
                "http_status",
            }
