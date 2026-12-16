"""One synthetic read tool over real local MCP stdio, with a stub authorizer."""

import asyncio
import sys
from pathlib import Path

from adapters.mcp import authorize_call_tool
from adapters.tool_authorization import (
    AuthorizationDecision,
    AuthorizationOutcome,
    RunContext,
)

CONTEXT = RunContext("reader", ("reader",), "fixture", "local")
PRIVATE = "internal-test-marker"


async def serve(events):
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server

    server = Server("fixture")

    def record(event):
        with events.open("a", encoding="utf-8") as stream:
            print(event, file=stream)

    class Decisions:
        def authorize(self, call, context):
            if context != CONTEXT or call.tool != "read_fixture":
                raise ValueError("unexpected context")
            record("authorize")
            case = call.arguments["id"]
            if case == "timeout":
                raise TimeoutError(PRIVATE)
            if case == "malformed":
                return None
            return AuthorizationDecision(AuthorizationOutcome(case), PRIVATE)

    @server.list_tools()
    async def tools():
        return [
            types.Tool(
                name="read_fixture",
                description="Read synthetic data",
                inputSchema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                    "additionalProperties": False,
                },
            )
        ]

    async def read(name, arguments):
        record("execute")
        return [types.TextContent(type="text", text="fixture result")]

    server.call_tool()(authorize_call_tool(Decisions(), lambda *_: CONTEXT, read))
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


async def exercise(tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    events = tmp_path / "events"
    events.touch()
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(Path(__file__).resolve()), str(events)],
        env={"PYTHONPATH": str(Path(__file__).resolve().parents[1])},
    )
    with (tmp_path / "stderr").open("w", encoding="utf-8") as log:
        async with (
            stdio_client(params, errlog=log) as streams,
            ClientSession(*streams) as client,
        ):
            info = await client.initialize()
            print("Negotiated MCP", info.protocolVersion)
            assert info.protocolVersion == "2025-11-25"
            assert [tool.name for tool in (await client.list_tools()).tools] == [
                "read_fixture"
            ]
            assert not events.read_text()
            for case in [
                "allow",
                "deny",
                "require_approval",
                "timeout",
                "malformed",
                42,
            ]:
                events.write_text("")
                result = await client.call_tool("read_fixture", {"id": case})
                expected = [] if case == 42 else ["authorize"]
                if case == "allow":
                    expected.append("execute")
                    assert result.content[0].text == "fixture result"
                assert result.isError == (case != "allow")
                assert PRIVATE not in result.model_dump_json()
                assert events.read_text().splitlines() == expected
    assert PRIVATE not in (tmp_path / "stderr").read_text(encoding="utf-8")


def test_stdio_dispatch(tmp_path):
    import pytest

    pytest.importorskip("mcp")
    asyncio.run(asyncio.wait_for(exercise(tmp_path), timeout=45))


if __name__ == "__main__":
    asyncio.run(serve(Path(sys.argv[1])))
