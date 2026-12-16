"""Keep the HTTP client usable without the service and evaluation stack."""

import ast
import json
import sys
from pathlib import Path

import httpx

from adapters import (
    AuthorizationOutcome,
    OpaToolCallAuthorizer,
    ProposedToolCall,
    RunContext,
)
from asg_sdk import AsgClient


def test_client_direct_imports():
    root = Path(__file__).resolve().parents[1]
    sdk = root / "asg_sdk"
    paths = [
        *sdk.rglob("*.py"),
        root / "adapters/__init__.py",
        root / "adapters/tool_authorization.py",
    ]
    for path in paths:
        allowed = sys.stdlib_module_names | {"httpx", "asg_sdk"}
        if sdk not in path.parents:
            allowed |= {"adapters.tool_authorization"}
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level:
                modules = [node.module]
            else:
                continue
            for module in modules:
                assert module in allowed or module.split(".")[0] in allowed, (
                    path,
                    module,
                )


def test_shared_adapter_uses_sdk_without_running_a_tool():
    requests = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "allowed": False,
                "reason": "approval_required",
                "audit_id": "event-1",
            },
        )

    transport = httpx.MockTransport(respond)
    http = httpx.Client(base_url="https://gateway.invalid", transport=transport)
    with AsgClient(
        "https://gateway.invalid", "test", "tenant", session_id="run", client=http
    ) as client:
        decision = OpaToolCallAuthorizer(client).authorize(
            ProposedToolCall("example.read", {"item": "sample"}),
            RunContext("reader", ("viewer",), "tenant", "run"),
        )

    assert decision.decision == AuthorizationOutcome.REQUIRE_APPROVAL
    assert decision.audit_id == "event-1"
    (request,) = requests
    assert request.url.path == "/v1/gateway/decide"
    body = json.loads(request.content)
    assert body["context"]["principal"] == {"id": "reader", "roles": ["viewer"]}
    assert body["context"]["arguments"] == {"item": "sample"}
