# Related work

ASG asks whether a proposed operation may proceed under an operator's policy and how to record that decision. Several existing systems address parts of this question. The comparisons below describe responsibilities. No comparative performance or security ranking is implied.

## Policy and permissions

| Project | Responsibility | Relationship to ASG |
| --- | --- | --- |
| [Open Policy Agent](https://www.openpolicyagent.org/docs) | Evaluates rules written in Rego against structured input. | ASG uses OPA for policy decisions. ASG supplies call context and implements the approval and execution workflow. |
| [Cedar](https://docs.cedarpolicy.com/) | Expresses authorization rules for principals, actions and resources with optional context. | An alternative policy language to consider when designing a decision service. The current ASG implementation uses Rego. |
| [OpenFGA](https://openfga.dev/docs/authorization-concepts) | Models permissions through relationships between users and objects. | A relationship check can answer who may access a record. ASG also handles the lifecycle of a particular proposed call. |

## Runtimes, gateways and delegated authority

| Project | Responsibility | Relationship to ASG |
| --- | --- | --- |
| [LangGraph](https://docs.langchain.com/oss/python/langgraph/overview) | Coordinates stateful agent workflows. | The [example](integrations/langgraph.md) places the decision inside a tool node. A workflow developer must wire each relevant path. |
| [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/guardrails/) | Applies guardrails to supported tool inputs and outputs. | The [ASG adapter](integrations/openai-agents.md) connects a custom function tool to an authorizer. A framework check alone does not establish backend isolation. |
| [Model Context Protocol authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) | Defines authorization for access to protected HTTP-based MCP servers. | Access to a server and approval of an individual operation are different decisions. This comparison makes no claim of ASG protocol support. |
| [agentgateway](https://agentgateway.dev/docs/) | Routes and governs traffic between AI clients and services. | A shared proxy may already meet a deployment's requirements. Check which operations it mediates before adding another service. |
| [Tenuo](https://github.com/tenuo-ai/tenuo) | Represents delegated authority using scoped cryptographic warrants. | Compare how authority travels between actors with ASG's [single-use server-side grants](adr/0003-single-use-grants-via-atomic-getdel.md). The [trace audit](audits/tenuo-agentdojo-89-same-tool-pairs.md) studies evaluation methodology. |

## Evaluation

[AgentDojo](https://github.com/ethz-spylab/agentdojo) supplies tasks and scoring for tool-using agents. ASG is one component evaluated in that environment. The [results guide](research-evidence.md) distinguishes standalone goal runs from scored cases and explains why both matter.

## When is ASG useful?

If an application already checks every operation against its own policy and records the required approvals, adding ASG may duplicate existing controls. A separate service is worth evaluating when multiple runtimes need the same decision rules, approval records and enforcement semantics. That benefit depends on [controlling every relevant execution path](architecture.md#trust-and-deployment).
