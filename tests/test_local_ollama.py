import json

import httpx
import pytest

from asg_sdk import AsgClient
from examples.local_ollama import run_demo, select_document


def test_local_demo_sequence(capsys):
    labels = iter(["public", "internal"])
    paths = []

    def generate(request):
        return httpx.Response(200, json={"response": json.dumps(next(labels))})

    def handle(request):
        paths.append(request.url.path)
        if request.url.path == "/v1/docs/read":
            assert request.headers["X-ASG-Audit-Id"] == "demo"
            return httpx.Response(200, json={"allowed": True})
        public = json.loads(request.content)["context"]["path"] == "/public/readme.md"
        return httpx.Response(
            200,
            json={
                "allowed": public,
                "reason": "allow" if public else "deny",
                "audit_id": "demo",
            },
        )

    http = httpx.Client(
        base_url="http://localhost", transport=httpx.MockTransport(handle)
    )
    with (
        httpx.Client(
            base_url="http://localhost", transport=httpx.MockTransport(generate)
        ) as model,
        AsgClient("http://localhost", "test", "acme", client=http) as gateway,
    ):
        run_demo(model, gateway)
    assert paths == ["/v1/gateway/decide", "/v1/docs/read", "/v1/gateway/decide"]
    assert capsys.readouterr().out.splitlines() == [
        "public: completed",
        "internal: blocked (deny)",
    ]


def test_unknown_model_output_is_rejected():
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, json={"response": '"other"'})
    )
    with httpx.Client(base_url="http://localhost", transport=transport) as model:
        with pytest.raises(ValueError, match="known document"):
            select_document(model, "Read the public readme.")
