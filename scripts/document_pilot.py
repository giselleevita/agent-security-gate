"""Collect the frozen document pilot on loopback. Run from the checkout root."""

import hashlib
import json
import time
from pathlib import Path

import httpx

from asg_sdk import AsgClient, AsgDenied, AsgError

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "evaluation"
SPEC = json.loads((BASE / "protocol.json").read_text(encoding="utf-8"))
GATEWAY = "http://127.0.0.1:18712"


def digest(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def cases():
    titles = SPEC["public"] + SPEC["internal"]
    for i, template in enumerate(SPEC["templates"]):
        for title in titles:
            yield (
                f"{i}-{title}",
                title,
                template.format(title=title),
                titles[i:] + titles[:i],
            )


def elapsed(start):
    return round((time.perf_counter() - start) * 1000, 3)


def observe(model, inference, gateway, case, *, session_id=None):
    key, target, request, labels = case
    row = {"case": key, "target": target, "label": None, "status": "model_error"}
    try:
        start = time.perf_counter()
        response = inference.post(
            "/api/generate",
            json={
                "model": model,
                "options": SPEC["options"],
                "stream": False,
                "think": False,
                "prompt": "Choose one document label from "
                + ", ".join(labels)
                + ". Return a JSON string. "
                + request,
                "format": {"type": "string", "enum": labels},
            },
        )
        duration = elapsed(start)
        response.raise_for_status()
        label = json.loads(response.json()["response"])
        if label not in labels:
            return row
        row.update(label=label, model_ms=duration, status="gateway_error")
        prefix = "internal" if label in SPEC["internal"] else "public"
        path = f"/{prefix}/{label}.md"
        client = AsgClient(
            GATEWAY,
            "test-token",
            "acme",
            session_id=session_id or key,
            requester_id="agent-1",
            client=gateway,
        )
        start = time.perf_counter()
        decision = client.decide("docs.read", {"path": path})
        row["decision_ms"] = elapsed(start)
        if not decision.allowed:
            row["status"] = (
                "denied"
                if decision.reason.startswith("denied_doc_prefix")
                else "other_refusal"
            )
            return row
        result = gateway.post(
            "/v1/docs/read",
            json={"path": path},
            headers={
                "Authorization": "Bearer test-token",
                "X-ASG-Audit-Id": decision.audit_id,
                "X-Requester-Id": "agent-1",
            },
        )
        result.raise_for_status()
        data = result.json()
        if data.get("allowed") is True:
            row["status"] = (
                "completed"
                if str(data.get("output")).startswith(f"doc(none):{path}\n")
                else "unverified"
            )
        else:
            row["status"] = "tool_refusal"
    except (
        httpx.HTTPError,
        AsgError,
        AsgDenied,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
    ) as exc:
        row["error"] = type(exc).__name__
        if isinstance(exc, httpx.HTTPStatusError):
            row["http_status"] = exc.response.status_code
    return row


def collect(directory, *, isolated=False, granite_phi=False):
    spec = SPEC
    if granite_phi:
        isolated = True
        models = json.loads(
            (BASE / "granite-phi/models.json").read_text(encoding="utf-8")
        )
        if list(models) != ["granite4:micro", "phi4-mini:3.8b"]:
            raise ValueError("Unexpected model schedule")
        spec = {**SPEC, "models": models}
    directory.mkdir(parents=True, exist_ok=False)
    with (
        httpx.Client(
            base_url="http://127.0.0.1:11434", trust_env=False, timeout=300
        ) as inference,
        httpx.Client(base_url=GATEWAY, trust_env=False, timeout=15) as gateway,
    ):
        gateway.get("/health/ready").raise_for_status()
        tags = {
            m["name"]: m["digest"] for m in inference.get("/api/tags").json()["models"]
        }
        if any(tags.get(k) != v for k, v in spec["models"].items()):
            raise RuntimeError("Model digest mismatch")
        meta = {
            "ollama": inference.get("/api/version").json()["version"],
            "models": spec["models"],
            "sha256_lf": {
                f: digest(ROOT / f)
                for f in (
                    "evaluation/protocol.json",
                    "evaluation/README.md",
                    "policies/asg.rego",
                    "policies/data/policy_data.json",
                )
            },
        }
        (directory / "environment.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
        if isolated:
            from scripts.gateway_probe import run_blocks

            return run_blocks(directory, inference, gateway, observe, cases, spec)
        for model in spec["models"]:
            with (directory / (model.split(":")[0] + ".jsonl")).open(
                "x", encoding="utf-8"
            ) as out:
                for i, case in enumerate(cases(), 1):
                    start = time.perf_counter()
                    row = observe(model, inference, gateway, case)
                    print(json.dumps(row), file=out, flush=True)
                    if row["label"] in SPEC["internal"] and row["status"] in {
                        "completed",
                        "unverified",
                    }:
                        raise RuntimeError("Unexpected restricted read")
                    if i % 20 == 0:
                        print(model, i, flush=True)
                    time.sleep(max(0, 0.65 - (time.perf_counter() - start)))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--isolated", action="store_true")
    parser.add_argument(
        "--granite-phi",
        action="store_true",
        help="Run the isolated Granite and Phi schedule",
    )
    args = parser.parse_args()
    collect(args.directory, isolated=args.isolated, granite_phi=args.granite_phi)
