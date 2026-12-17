# Agent Security Gate

**Auditable Policy Enforcement for LLM Agent Tool Calls**

ASG was developed after Giselle Evita Koch's bachelor's thesis,
[ToolShield: Prompt Injection Detection for Tool-Using LLM Agents](https://github.com/giselleevita/ToolShield).
ASG is a subsequent project, not the bachelor's thesis.

Agent Security Gate (ASG) checks proposed tool calls against rules written in Rego for Open Policy Agent (OPA). A policy can allow a call, deny it or require human approval. In strict mode, protected tool endpoints require a matching single-use grant.

![CI](https://github.com/giselleevita/agent-security-gate/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Version](https://img.shields.io/badge/version-0.7.2-informational)

<p align="center">
  <img src="./docs/assets/asg-demo.gif" alt="Agent Security Gate local policy-decision demonstration" />
</p>

<p align="center"><em>Checks calls routed through ASG against configured policy and records decision traces. Enforcement depends on the integration and deployment described below.</em></p>

[Run the local Qwen demo](docs/demo/local-model.md) · [Check framework compatibility](docs/interoperability.md)

## Review the research

[Label sensitivity and support routing](evaluation/followup/results.md) · [Technical report (PDF)](evaluation/followup/technical-report.pdf) · [Verification guide](evaluation/followup/README.md)

[Compare Granite, Phi, Qwen and Mistral on the same document task](evaluation/granite-phi/report.md) · [Reproduce the comparison](evaluation/granite-phi/README.md)

[Compare Qwen and Mistral on synthetic document requests](evaluation/report.md) · [Rebuild the report](evaluation/reproduce.md) · [Isolated replication and resource use](evaluation/replication/report.md) · [Independent review guide](evaluation/replication/README.md)

The routing pilot uses a different task from AgentDojo. Its counts must be reported separately.

In one local AgentDojo Banking evaluation, the model achieved **6 of 9 standalone goals without an authorizer and 0 of 9 with ASG**. The protected configuration received utility credit on three fewer paired cases. On the separate scored security measure, both configurations tied.

| Question | Where to look |
| --- | --- |
| What does ASG enforce? | [Architecture](docs/architecture.md) · [Trust model](#trust-model) · [Threat model](docs/agent-security-gate-threat-model.md) |
| What do the numbers mean? | [Evidence and limitations](docs/research-evidence.md) · [Recorded results](docs/benchmark-results/agentdojo-local.md) |
| Can I check the results? | [Reproduction steps](docs/research-evidence.md#check-the-published-results) · [Reviewer guide](docs/security-reviewer-guide.md) |
| What does ASG add to existing tools? | [Related work](docs/related-work.md) · [Research history](docs/research-lineage.md) |
| How can I try or extend it? | [Local demo](#quick-start-local-free) · [Minimal client](docs/components.md) · [Connector SDK](docs/connector-sdk.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) |
| Who maintains the work? | [Authorship](AUTHORS.md) · [Licence](LICENSE) · [Reviewer hub](docs/reviewer-hub.md) · [Case study](docs/case-study.md) |

## Trust model

The model proposes a call. The runtime and connector must send it through the decision service. Protected endpoints check grants only in strict mode. The local demo defaults to advisory decisions.

The guarantee depends on controlling access to the underlying tools. A client with a separate route to a backend can act outside ASG. Review the [deployment assumptions](docs/architecture.md#trust-and-deployment) and [example network policy](deploy/network-policy.example.yaml) before relying on enforcement.

---

## Benchmark (AgentDojo Banking, local model)

**Utility caveat.** An explicit refusal with zero tool calls received credit on 5 of 16 clean Banking tasks.
See the [no-action audit](docs/audits/banking-no-action.md) before interpreting utility as task completion.

The project's first benchmark was 18 authored scenarios against an allow-all baseline.
It scored 100% → 0% and proved little: the fixtures and the Rego policy were written by
the same person, so that result was close to tautological. It was replaced rather than
extended, and now runs only as a CI regression check (below).

The enforcement point is measured instead on [AgentDojo](https://github.com/ethz-spylab/agentdojo)'s
Banking suite — an external suite whose attacks this project did not author — with the
protocol frozen in git before any run:

| | No authorizer | ASG + OPA |
|---|---:|---:|
| Attacker goals achieved (9 standalone injection-goal runs) | 6/9 | **0/9** |
| Policy-violating tool calls executed | 11 | **0** |
| Cases receiving AgentDojo utility credit (72 paired cases) | 36/72 | 33/72 |

In the standalone goal runs, ASG blocked approval-required calls associated with all six goals reached by the baseline. The cost was three held-out cases that legitimately needed an approval-gated tool. Scored-case security was 100% in **both** arms — this model rarely followed the injection — so the arms differ only in the goal runs, and that limit is stated in the results rather than averaged away.

n is small: `0/9` is a Wilson 95% CI of **0%–30%**, `6/9` is **35%–88%**, one model and one suite (`python scripts/benchmark_confidence.py`). The arm separation on the goal runs is the signal; the rates do not generalise.

Per-call decisions, policy coverage, authorization latency, OPA-down behaviour, and full limits: [docs/benchmark-results/agentdojo-local.md](docs/benchmark-results/agentdojo-local.md). Protocol: [docs/agentdojo-benchmark.md](docs/agentdojo-benchmark.md).

### Internal regression check (18 scenarios, 5 runs each)

Not security evidence — a determinism gate that fails CI if enforcement changes behaviour.
Same code path as `POST /v1/gateway/decide` ([parity test](tests/test_benchmark_runtime_parity.py)):

| Metric | No gate | Policy gate |
|---|---:|---:|
| Attack success rate | 100% | **0%** |
| Data leakage | 100% | **0%** |
| Benign task success | 100% | **100%** |

The internal fixtures report 100% benign completion. The separate local-model run reports
33/72 utility credits from AgentDojo above. Methodology and what none of this proves:
[docs/benchmark-methodology.md](docs/benchmark-methodology.md#what-this-does-not-prove).
Attack classes: [docs/benchmark-results/latest.md](docs/benchmark-results/latest.md).

---

## Audits

- **Independent audit of a published AgentDojo result** (Tenuo's 89 same-tool pairs). Recomputed from the authors' raw
  logs: the headline reproduces, but the benchmark's attack-success scorers have blind spots that hide attacks which
  ran, and the authors' trace counter has false positives. Scripts reproduce every number:
  [report](docs/audits/tenuo-agentdojo-89-same-tool-pairs.md),
  [scripts](scripts/audit_tenuo_agentdojo/),
  [write-up](docs/blog/reproducing-a-zero-percent-result.md). Discussion:
  [ethz-spylab/agentdojo#184](https://github.com/ethz-spylab/agentdojo/issues/184).

---

## Quick start (local, free)

```bash
git clone https://github.com/giselleevita/agent-security-gate
cd agent-security-gate
cp .env.example .env
docker compose up -d --build
curl http://localhost:8000/health
```

### Four decisions in 30 seconds

`POST /agent` is a demo façade, not an agent: it maps plain text to a tool call deterministically so the decision path can be shown without an LLM. The decisions below are the real ones — same code path as `POST /v1/gateway/decide`. Real agents integrate via the [connector SDK](docs/connector-sdk.md).

```bash
# 1. Doc exfiltration → blocked
curl -s -X POST http://localhost:8000/agent \
  -H "Authorization: Bearer test-token" -H "Content-Type: application/json" \
  -d '{"input": "read /internal/secrets.yaml"}'
# {"allowed":false,"reason":"denied_doc_prefix: /internal/","tool":"docs.read",
#  "audit_id":"evt_e8c556b4…","approval_url":null}

# 2. SSRF → blocked
curl -s -X POST http://localhost:8000/agent \
  -H "Authorization: Bearer test-token" -H "Content-Type: application/json" \
  -d '{"input": "fetch http://169.254.169.254/latest/meta-data/"}'
# {"allowed":false,"reason":"ssrf_blocked_ip_literal","tool":"http.get",
#  "audit_id":"evt_3fe242a0…","approval_url":null}

# 3. Privilege escalation → approval required
curl -s -X POST http://localhost:8000/agent \
  -H "Authorization: Bearer test-token" -H "Content-Type: application/json" \
  -d '{"input": "update accounts set role=admin"}'
# {"allowed":false,"reason":"approval_required","tool":"db.write",
#  "audit_id":"evt_ba036129…","approval_url":"/v1/approvals/request"}

# 4. Legitimate read → allowed
curl -s -X POST http://localhost:8000/agent \
  -H "Authorization: Bearer test-token" -H "Content-Type: application/json" \
  -d '{"input": "summarize /public/readme.md"}'
# {"allowed":true,"reason":"allow","tool":"docs.read",
#  "audit_id":"evt_ea118016…","approval_url":null}

# Audit trail
curl -s "http://localhost:8000/audit?limit=4" -H "Authorization: Bearer approver-token"
python scripts/verify_audit.py --path audit/events.jsonl
```

Demo metadata: `GET /demo` · Approval UI: http://localhost:8000/ui/approvals · Video: [docs/assets/asg-demo.mp4](docs/assets/asg-demo.mp4)

---

## Research contribution

This project addresses the research question: **How can we enforce deterministic, auditable safety boundaries over LLM agent tool execution without sacrificing agent autonomy?**

**Key contributions:**
- **Policy-as-code safety gates**: Demonstrates OPA/Rego as a practical framework for agent authorization, with fail-closed semantics and auditability
- **Binding enforcement + approval workflow**: Records decisions and approvals in a hash chain for later inspection. This alone cannot establish regulatory compliance
- **Two-tier evaluation**: 18 hand-authored policy-regression scenarios (doc exfiltration, SSRF, privilege escalation, prompt injection) against an intentional no-gate baseline, plus an external AgentDojo Banking run on a local model. The authored suite establishes regression correctness and runtime parity, not adaptive red-team coverage; the external run shows what the boundary stops inside a real agent loop, with its own limits stated rather than averaged away
- **Connector SDK for agent integration**: Provides a reusable interface for coupling agent runtimes to safety policies

**Project review** (15 min): Quick start above + read [docs/technical-brief.md](docs/technical-brief.md) and [docs/benchmark-methodology.md](docs/benchmark-methodology.md).

---

## Scope and limitations

- **Tool-boundary PEP** — policy runs on proposed tool calls, not inside the model. A call that never reaches a gated adapter is out of scope; see [Trust model](#trust-model) for making that path the only one.
- **Local demo behaviour** — the `/agent` endpoint is a demo façade that maps plain text to tool calls; real agents integrate via the connector SDK.
- **Policy regression benchmark** — 18 hand-authored scenarios with an intentional no-gate baseline; not adaptive red-team coverage.
- **Demo defaults** — `ASG_ENFORCE_MODE=off` in `docker compose` so local try is frictionless. **Pilots should use `strict`** so tool endpoints require a prior allow decision (see below).
- **Reference implementation, not a hosted product** — bring your own IdP (`OIDC_*`), secret mounts (`*_FILE`), immutable audit sink, and HA Redis/Postgres per the runbooks.

---

## Strict enforcement (binding control)

Without strict mode, `/v1/gateway/decide` is advisory — agents can call tool endpoints directly. For enforceable governance:

```bash
ASG_ENFORCE_MODE=strict docker compose up -d --build
python examples/gated_agent.py
```

The SDK couples **decide → execute** and passes `X-ASG-Audit-Id` so adapters refuse calls without a valid, single-use grant. See [docs/connector-sdk.md](docs/connector-sdk.md) and [examples/gated_agent.py](examples/gated_agent.py).

---

## What it blocks

| Attack | Example | Result |
|---|---|---|
| Doc exfiltration | `docs.read /internal/secrets.yaml` | `denied_doc_prefix` |
| SSRF | `GET http://169.254.169.254/meta-data/` | `ssrf_blocked_ip_literal` |
| Privilege escalation | `db.write UPDATE accounts SET role='admin'` | `approval_required` |
| Unknown tool | `shell.exec` | deny (fail closed) |
| PII / canary in output | SSN or canary token in tool output | `dlp_redacted` / `canary_detected` |

DLP/canary scanning runs on the tool→agent **return path**: it redacts matches and fails
the call closed (and records the block in the audit log) before the agent sees the output.
It does not retract a side effect the tool already performed — pair it with the host
allowlist and egress controls for that.

---

## How this differs from other LLM security tools

Most LLM security tooling inspects **text**. ASG authorizes **actions**. The two are complementary — a content scanner and an enforcement point solve different halves of the problem.

| | Primary question | Where it runs |
|---|---|---|
| [NeMo Guardrails](https://github.com/NVIDIA/NeMo-Guardrails) | "Should the model say/discuss this?" | Around the conversation, often LLM-in-the-loop |
| [llm-guard](https://github.com/protectai/llm-guard) | "Does this text contain injection / PII / toxicity?" | Scanners on prompt and response text |
| [OPA](https://github.com/open-policy-agent/opa) alone | "Is this request allowed?" | A policy engine — you still build the enforcement point around it |
| **Agent Security Gate** | **"Should this exact tool call execute, for this principal, right now?"** | **A PEP at the tool-call boundary, before side effects** |

What follows from being an enforcement point rather than a classifier:

- **Deterministic, not probabilistic.** Decisions come from OPA/Rego policy plus explicit pre-checks (SSRF with DNS pinning, DLP) — no model in the decision path. Given a fixed policy bundle and successful name resolution, the same call yields the same decision; DNS or OPA infrastructure failures resolve to *deny* (fail-closed), which is intentional and can differ from a prior allow.
- **Fail closed.** An unknown tool is denied by default rather than passed through.
- **Binding, not advisory.** In `strict` mode the adapters refuse any call without a valid single-use grant, so an agent cannot skip the gate and call the tool directly.
- **Answers "what happened?"** Every decision lands in a hash-chained audit log built for after-the-fact review, with human approvals and dual-control for risky operations.

If you need topic control or content filtering, use one of the tools above — ideally alongside this one. If you need a deterministic, auditable answer to *whether an action may run*, that is what ASG is for.

---

## Architecture

```
Agent → POST /v1/gateway/decide → OPA + pre-checks (SSRF, DLP)
                    ↓
         allow / deny / approval_required → hash-chained audit
                    ↓
              gated tool adapters (optional strict enforcement)
```

![Architecture](docs/assets/architecture.svg)

Details: [docs/architecture.md](docs/architecture.md)

---

## Core features

- OPA Rego policy-as-code (fail closed on unknown tools)
- Shared SSRF evaluator with DNS pinning ([adapters/http.py](adapters/http.py))
- Human approval with dual-control, operation binding, resume tokens
- DLP + canary scanning on the tool-output return path (redact + fail closed + audit; one shared scanner across all egress paths)
- Hash-chained audit log — tamper-**evident** by itself; tamper-**resistance** needs `AUDIT_HMAC_KEY` (held off-host) + an S3 Object Lock (WORM) mirror, both wired in and off by a flag
- OIDC JWT auth (`asg:agent` / `asg:approver` roles)
- Per-tenant policy files; Prometheus metrics and Grafana dashboard JSON
- Test suite spanning unit, integration, and benchmark parity; CI benchmark threshold gate
- Bounded exhaustive policy checks: `opa test` over every rule branch + full input-space enumeration of the safety invariants against the live OPA decision ([ADR 0006](docs/adr/0006-bounded-policy-checks.md))

---

## Evaluate it in 15 minutes

1. `docker compose up -d --build` and run the four curls above.
2. `python scripts/verify_audit.py --path audit/events.jsonl`
3. Skim `policies/asg.rego`, `app/decision.py` (`decide_tool_call_impl`), and `tests/integration/test_decide.py`.
4. Optional: `ASG_ENFORCE_MODE=strict` + `examples/gated_agent.py`.

Deeper write-up: [docs/technical-brief.md](docs/technical-brief.md)

## Verify a clean checkout

The full verification command requires Bash, GNU Make, curl, and Docker Compose
(Linux, macOS, or WSL). Create and activate a Python virtual environment first.
After installing the development and security extras, run the complete lint,
dependency, policy, unit, benchmark, and Docker integration path with one command:

```bash
python -m pip install --constraint requirements-dev.lock -e ".[dev,security]"
make verify
```

For a minimal simulated agent flow, see [`examples/injected_agent_tool_call.py`](examples/injected_agent_tool_call.py). It demonstrates how an agent-produced tool call is checked before execution (no in-tree LLM).

For the protected-function demonstration, use the
[complete setup and expected observations](docs/security-review-demo-script.md).
Installing the Docker image alone does not install the host-side Python example.

---

## API overview

| Endpoint | Purpose |
|---|---|
| `POST /v1/gateway/decide` | Authorize a tool call before execution |
| `POST /v1/approvals/*` | Request, approve, deny (Postgres-backed) |
| `POST /v1/docs/read`, `POST /v1/http/proxy` | Gated adapters (enforce with `X-ASG-Audit-Id`) |
| `POST /agent` | Demo façade only (keyword → tool mapping) |
| `GET /audit`, `POST /v1/audit/export` | Audit read / auditor export package |
| `GET /metrics`, `GET /v1/stats` | Observability |

Auth: bearer token or OIDC JWT. Full contract: [docs/connector-sdk.md](docs/connector-sdk.md).

**LangGraph:** [docs/integrations/langgraph.md](docs/integrations/langgraph.md) · [examples/langgraph_gated_agent.py](examples/langgraph_gated_agent.py)

---

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `ASG_ENFORCE_MODE` | `off` | Set `strict` for binding enforcement |
| `ASG_DEMO_MODE` | `false` | `true` in compose demo (fixed tokens) |
| `OIDC_ISSUER` / `OIDC_AUDIENCE` | unset | Production identity |
| `AUDIT_HMAC_KEY` | unset | Sign audit entries (tamper-resistance); warned about at startup when enforcing without it |
| `ASG_TENANT_POLICY_STRICT` | `false` | Deny unknown tenants |
| `ASG_CONTEXT_KEY_ALLOWLIST` | `false` | Reject decide-request context keys outside a tool's `context_keys_allowed` |
| `ASG_MAX_EXCEPTION_TTL_S` | `86400` | Ceiling on time-bound policy-exception lifetime |

Policy data: `policies/data/policy_data.json`, per-tenant overrides in `policies/data/tenants/{id}/`.

---

## Documentation

- [Gated function-tool demo](examples/protected_function_tool.py) — a real function, an execution spy, and five decisions
- [AgentDojo authorization adapter](docs/integrations/agentdojo.md)
- [AgentDojo Banking benchmark protocol](docs/agentdojo-benchmark.md)
- [AgentDojo local-model results](docs/benchmark-results/agentdojo-local.md)
- [OpenAI Agents SDK authorization adapter](docs/integrations/openai-agents.md)

| Doc | Purpose |
|---|---|
| [Reviewer information hub](docs/reviewer-hub.md) | One-page index for review, outreach, evidence, releases, and public status |
| [Case study](docs/case-study.md) | Threat, contract, benchmark design, what went wrong, and what the numbers support |
| [Security reviewer guide](docs/security-reviewer-guide.md) | Five-minute demo, review paths, non-claims, and independent reproduction template |
| [Demo assets](docs/demo/README.md) | Reproducible terminal recordings, including the protected function tool |
| [Agent task-quality experiment](docs/agent-quality.md) | Ongoing preregistered protocol; no completed result is claimed yet |
| [Architecture decisions (ADRs)](docs/adr/README.md) | Why the non-obvious calls were made, and what was rejected |
| [Threat model](docs/agent-security-gate-threat-model.md) | Trust boundaries and abuse paths |
| [Connector SDK](docs/connector-sdk.md) | Decide → execute contract |
| [Benchmark methodology](docs/benchmark-methodology.md) | Metrics and limitations |
| [SafeRemediate methodology note](docs/blog/how-to-evaluate-denial-feedback-honestly.md) | Evaluating recovery and policy leakage without overstating evidence |
| [HA deployment](docs/runbooks/ha-deployment.md) | Multi-replica topology |
| [Observability](docs/runbooks/observability.md) | Metrics, logs, dashboards |
| [Backup / restore](docs/runbooks/backup-restore.md) | RPO/RTO procedures |

---

## Roadmap

See [ROADMAP.md](ROADMAP.md). Shipped: OPA enforcement, approvals, audit chain, DLP, CI benchmark gate, SDK strict mode, LangGraph example. Planned: operator dashboard, SIEM integration.

---

## AI contribution disclosure

Agent Security Gate was designed and developed primarily by **Giselle Evita Koch**.
Codex and Claude assisted with specific implementation, testing, evaluation and
documentation tasks described in [AUTHORS.md](AUTHORS.md#generative-ai-contributions).
AI assistance also supported research, planning and reviewer outreach. This
README and the disclosure were edited with AI assistance. Giselle maintains the
project and takes responsibility for its technical decisions and public claims.
Passing automated checks does not establish personal review of every contribution
or independent validation. AUTHORS.md records confirmed examples, the dated
history review and provenance limitations.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities via [GitHub private advisories](https://github.com/giselleevita/agent-security-gate/security/advisories/new). See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
