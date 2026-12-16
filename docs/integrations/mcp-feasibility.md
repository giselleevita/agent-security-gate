# Model Context Protocol feasibility

**Decision for ASG-11** — Prototype a server-side adapter for a single synthetic read tool over stdio. The [local prototype and reproduction steps](mcp.md) cover this narrow case. A general-purpose proxy would require a wider transport and lifecycle review.

## Where the decision belongs

MCP separates [transport authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) from [tool invocation](https://modelcontextprotocol.io/specification/latest/server/tools). A server can admit a client and still require an operation-specific decision. Start with a local server that controls the handler. Keep discovery free of tool side effects.

| MCP input | Proposed ASG mapping | Open question |
| --- | --- | --- |
| Authenticated connection | Build RunContext from server-owned identity and tenant configuration. | How will each deployment establish identity? |
| Tool name and validated arguments | Map a registered server and tool to ProposedToolCall using an explicit schema. | Which policy context matches the target handler? |
| Request identifier | Correlate logs separately from the ASG audit ID. | What retention and redaction rules apply? |
| Authorization result | Only an allow can proceed. A denial, timeout or unresolved approval stops dispatch. | How should the client resume after approval? |

The [shared adapter](../../adapters/tool_authorization.py) provides the decision interface. A custom MCP handler still needs its own enforcement plan. Its context envelope differs from the built-in document endpoint. Do not assume that a decision for one shape authorizes another.

## Scope of a first trial

1. Use [stdio](https://modelcontextprotocol.io/specification/latest/basic/transports) with one local fixture and a configured test identity. Keep HTTP authorization out of the first trial.
2. Count handler invocations for allow, deny, pending approval, invalid input and gateway failure. Require exactly one invocation for a valid allow and zero for the other cases.
3. Verify that output and logs contain no credentials or private document contents. Check error responses against the pinned MCP SDK and distinguish protocol errors from tool execution errors.
4. Before claiming support, publish the negotiated protocol revision, SDK and client versions, transport and independent reproduction steps. Review Streamable HTTP identity and session handling separately.
