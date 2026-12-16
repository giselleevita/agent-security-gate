# Agent Security Gate — Roadmap

Public roadmap for Agent Security Gate. Track progress via [GitHub Issues](https://github.com/giselleevita/agent-security-gate/issues?q=is%3Aissue+label%3Aroadmap).

## Implemented

- [x] Pre-execution policy enforcement (OPA/Rego)
- [x] SSRF defense and DLP/canary scanning
- [x] Human approval workflow (single + dual-control)
- [x] Hash-chained audit log + export packages
- [x] Connector SDK + strict enforcement mode
- [x] CI benchmark gates and signed evidence bundles
- [x] LangGraph integration example
- [x] Minimal approval console (`/ui/approvals`)
- [x] Free local Docker demo with reproducible GIF and MP4 recordings
- [x] AgentDojo authorization evidence and protected-function demonstration
- [x] Read-only CI benchmark snapshots and downloadable evidence artifacts

## Evidence and open questions

The [AgentDojo evaluation](docs/research-evidence.md) covers one model and one suite.
The [LangGraph example](docs/integrations/langgraph.md) and [OpenAI Agents SDK adapter](docs/integrations/openai-agents.md) document integration paths. Independent adoption remains an open question.

## Validation work

- [x] Compare [wording and catalogue order](evaluation/followup/results.md) and evaluate a synthetic ticket workflow
- [x] Record [framework versions and isolated test results](docs/interoperability.md)
- [x] Demonstrate [local model routing](docs/demo/local-model.md)
- [x] Assess [MCP integration feasibility](docs/integrations/mcp-feasibility.md)
- [x] Compare [public document completion across two local models](evaluation/report.md)
- [ ] Replicate the AgentDojo comparison across additional models and suites
- [x] Measure [isolated sessions and gateway resource use](evaluation/replication/report.md)
- [x] Provide [independent review steps and a feedback form](evaluation/replication/README.md)
- [ ] Run the [optional hosted comparison](evaluation/replication/hosted.md) after confirming free quota
- [ ] Independent clean-checkout reproduction by an external reviewer

## Planned

- [ ] Multi-tenant admin control plane UI
- [ ] OpenTelemetry trace correlation for agent sessions
- [ ] SIEM integration (syslog / Splunk HEC export)
- [ ] Additional framework connectors such as CrewAI

## How to contribute

See [CONTRIBUTING.md](./CONTRIBUTING.md). Pick issues labeled `good first issue` or `roadmap`.
