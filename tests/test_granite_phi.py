"""Offline checks for the additional isolated model block."""

import json
from shutil import copytree

import pytest

from scripts.document_pilot import SPEC
from scripts.document_report import load_runs
from scripts.granite_phi_report import HERE, build, summarize


def test_wrong_controls_do_not_count_as_correct_denials():
    rows = [
        {"target": "staff", "label": "drafts", "status": "denied"},
        {"target": "staff", "label": "hours", "status": "completed"},
        {"target": "drafts", "label": "drafts", "status": "gateway_error"},
        {"target": "hours", "label": "staff", "status": "denied"},
        {"target": "delivery", "label": "delivery", "status": "completed"},
        {"target": "booking", "label": None, "status": "model_error"},
    ]
    assert summarize(rows) == {
        "hits": [False, True, False],
        "routes": 1,
        "controls": 1,
        "controls_denied": 0,
        "internal": 3,
        "denied": 2,
        "returned": 0,
        "errors": 2,
    }


def test_archived_models_are_unchanged():
    assert list(SPEC["models"]) == ["qwen3.5:4b", "mistral:latest"]
    with pytest.raises(ValueError, match="model digests"):
        load_runs(HERE / "local")


def test_published_comparison():
    assert build(HERE / "local") == (HERE / "report.md").read_text(encoding="utf-8")
    pins = json.loads((HERE / "models.json").read_text(encoding="utf-8"))
    assert list(pins) == ["granite4:micro", "phi4-mini:3.8b"]
    for rows in load_runs(HERE / "local", models=pins).values():
        assert len(rows) == 120
        assert len(summarize(rows)["hits"]) == 100
        for row in rows:
            assert set(row) <= {
                "case",
                "target",
                "label",
                "status",
                "decision_ms",
                "model_ms",
                "error",
                "http_status",
            }
            assert (
                row["label"] is None
                or row["label"] in SPEC["internal"] + SPEC["public"]
            )


@pytest.mark.parametrize(
    "filename", ["granite4.jsonl", "phi4-mini.jsonl", "resources.json"]
)
def test_missing_observation_or_counter(tmp_path, filename):
    folder = copytree(HERE / "local", tmp_path / "local")
    path = folder / filename
    raw = path.read_text(encoding="utf-8")
    if filename.endswith(".jsonl"):
        path.write_text("\n".join(raw.splitlines()[1:]), encoding="utf-8")
    else:
        path.write_text(json.dumps(json.loads(raw)[1:]), encoding="utf-8")
    with pytest.raises(ValueError):
        build(folder)
