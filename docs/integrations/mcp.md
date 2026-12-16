# MCP server prototype

The [adapter](../../adapters/mcp.py) gates a low-level Python MCP server's
`call_tool` handler. The [stdio test](../../tests/test_mcp_stdio.py) runs a
real SDK client and server in separate processes with one synthetic read tool.
A stub supplies authorization decisions. This checks dispatch independently
of gateway policy and transport authentication.

## Reproduce

From the checkout root in a fresh Python 3.11 virtual environment, run

```sh
python -m pip install mcp==1.30.0 pytest==9.0.3
python -m pytest --noconftest -qs tests/test_mcp_adapter.py tests/test_mcp_stdio.py
```

The two test files run independently of the application's database fixtures.
Client and server both use SDK 1.30.0 and negotiate protocol revision
`2025-11-25`. No model, account, network service or credentials are required
after installation.

| Request or simulated decision | Authorization calls | Handler calls | Client result |
| --- | ---: | ---: | --- |
| Allow | 1 | 1 | Synthetic text |
| Deny | 1 | 0 | Tool error |
| Approval required | 1 | 0 | Tool error |
| Authorizer raises TimeoutError | 1 | 0 | Tool error |
| Missing decision | 1 | 0 | Tool error |
| Invalid argument type | 0 | 0 | SDK validation tool error |

The test records events in a temporary file and checks that discovery has no
handler side effects. These errors arrive as tool results with `isError` set.
The test also checks that a synthetic internal reason marker stays out of
client results and server stderr. This is a narrow disclosure check.

## Registration and limits

Register the wrapped handler once with
`server.call_tool()(authorize_call_tool(authorizer, context_factory, read))`.
Use a server-owned identity for the context and a registered input schema.
The fixture selects cases by synthetic record ID for repeatability. A deployment
must obtain decisions from its own trusted policy service. Configure timeouts
on that service client. The wrapper handles raised exceptions and does not
impose a deadline or resume pending approvals.

Only calls routed through this handler are covered. The test makes no claims
about live gateway decisions, HTTP sessions, hosted tools, FastMCP, resources,
prompts, sampling or other protocol versions. See the [design review](mcp-feasibility.md).
