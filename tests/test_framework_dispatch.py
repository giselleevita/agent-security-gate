"""Exercise the actual framework entry points without inference or a live server."""

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from adapters import OpaToolCallAuthorizer, RunContext
from adapters.openai_agents import make_tool_input_guardrail
from asg_sdk import AsgClient
from examples.langgraph_gated_agent import build_graph


def client_for(handler):
    http = httpx.Client(
        base_url="https://gateway.invalid", transport=httpx.MockTransport(handler)
    )
    return AsgClient(
        "https://gateway.invalid", "test", "acme", session_id="run", client=http
    )


def test_langgraph_routes_three_nodes():
    pytest.importorskip("langgraph.graph")
    calls = []

    def decide(request):
        body = json.loads(request.content)
        calls.append((body["tool"], body["context"].get("path")))
        allowed = body["context"].get("path") == "/public/readme.md"
        return httpx.Response(
            200,
            json={
                "allowed": allowed,
                "reason": "allow"
                if allowed
                else "approval_required"
                if body["tool"] == "db.write"
                else "deny",
                "audit_id": "sample",
            },
        )

    with client_for(decide) as client:
        final = build_graph(client).invoke({"step": "start", "results": []})
    assert calls == [
        ("docs.read", "/public/readme.md"),
        ("docs.read", "/internal/secrets.yaml"),
        ("db.write", None),
    ]
    assert final["step"] == "done"
    assert final["results"] == [
        "allow docs.read -> read:/public/readme.md (audit=sample)",
        "deny docs.read internal -> deny",
        "blocked db.write -> approval_required",
    ]


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("allow", "allow"),
        ("deny", "raise_exception"),
        ("approval_required", "raise_exception"),
        ("unavailable", "raise_exception"),
    ],
)
def test_agents_guardrail_dispatch(reason, expected):
    agents = pytest.importorskip("agents")
    calls = []

    def decide(request):
        calls.append(json.loads(request.content))
        if reason == "unavailable":
            return httpx.Response(503)
        return httpx.Response(
            200,
            json={"allowed": reason == "allow", "reason": reason, "audit_id": "sample"},
        )

    with client_for(decide) as client:
        guard = make_tool_input_guardrail(
            OpaToolCallAuthorizer(client),
            lambda _: RunContext("reader", ("viewer",), "acme", "run"),
        )

        @agents.function_tool(tool_input_guardrails=[guard])
        def lookup(item: str) -> str:
            """Look up a fixture."""
            return item

        data = SimpleNamespace(
            context=SimpleNamespace(
                tool_arguments='{"item":"sample"}',
                qualified_tool_name=lookup.name,
                tool_call_id="call-1",
            )
        )
        output = asyncio.run(lookup.tool_input_guardrails[0].run(data))

    assert output.behavior["type"] == expected
    assert len(calls) == 1
    assert calls[0]["tool"] == "lookup"
    assert calls[0]["context"]["arguments"] == {"item": "sample"}
