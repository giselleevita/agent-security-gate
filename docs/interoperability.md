# Integration compatibility

Checked on 16 December 2026 with Python 3.11. Versions describe specific checks. Other combinations are unverified.

| Component | Version | Evidence | Limit |
| --- | --- | --- | --- |
| [Ollama demo](demo/local-model.md) | Ollama 0.40.21, qwen3.5:4b (2a654d98e6fb) | Live CPU run against local strict Compose gateway. Public read completed and internal read was denied. | Two synthetic requests. The first GPU attempt timed out. |
| [LangGraph](integrations/langgraph.md) | 1.2.11 | Compiled example graph invoked all three nodes. Tests check call order, allow, denial and approval handling. | Simulated decisions and tool functions. |
| [OpenAI Agents SDK](integrations/openai-agents.md) | 0.21.1 | Function tool guardrail dispatch checked for allow, denial, approval required and gateway unavailability. | Synthetic SDK input context and simulated gateway. No hosted model call. |
| [AgentDojo](integrations/agentdojo.md) | 0.1.35 | [Existing runtime and protocol tests](../tests/test_framework_adapters.py) cover function protection and the frozen suite. | No fresh benchmarking in this check. |
| [MCP](integrations/mcp.md) | Python SDK 1.30.0 | Local stdio client and server, one synthetic read tool, six dispatch cases. | Simulated decisions. No live gateway or HTTP transport. |

## Repeat the framework checks

Use a separate Python 3.11 environment at the checkout root.

```sh
python -m pip install -c requirements-agentdojo.lock langgraph openai-agents==0.21.1 pytest
python -c "import agents, langgraph.graph"
python -m pytest --noconftest -q tests/test_framework_dispatch.py tests/test_local_ollama.py
```

Expect five framework cases and two simulated demo cases. Treat skips as missing coverage. The [CI adapter step](../.github/workflows/ci.yml) imports both frameworks and AgentDojo before testing them. The real model demo remains a separate manual check. When changing a pin, rerun the relevant checks and record the version, date, transport and outstanding gaps here.
