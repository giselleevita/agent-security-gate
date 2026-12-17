# Reviewer information hub

Bookmark this page when working from another device:

<https://github.com/giselleevita/agent-security-gate/blob/main/docs/reviewer-hub.md>

## Choose a review track

These tracks cover different evidence. Record the exact checkout commit and track
in your findings; matching saved tables does not establish fresh inference or
production security. No completed external reproduction is recorded here yet.

| Track | Pinned source | Instructions and scope |
| --- | --- | --- |
| Historical enforcement demonstration | v0.7.1, `00182b9cebb32cc967cf07674fe2bf8ed4c1d19f` | [Demonstration script](security-review-demo-script.md) and [security reviewer guide](security-reviewer-guide.md). This is the original release review. |
| Document-routing study | `b583d71b9e75f3dda9a310cf283aa55087ae1f26` | [Setup corrections](../evaluation/setup.md), [review levels A/B/C](../evaluation/replication/README.md), and [feedback form](../evaluation/replication/review.md). A rebuilds saved tables, B checks a saved case manually, C repeats inference. |
| MCP stdio prototype | `b583d71b9e75f3dda9a310cf283aa55087ae1f26` | [MCP instructions and limits](integrations/mcp.md). A real SDK client/server uses simulated authorization decisions; this does not validate live gateway policy or HTTP authorization. |

The document-study [invitation on issue #65](https://github.com/giselleevita/agent-security-gate/issues/65#issuecomment-7784378005)
updates an issue whose title still refers to v0.7.1. The setup guides linked here
include later corrections; record any such instructions used with a pinned checkout.
For a review of newer code, explicitly record its commit instead of silently
substituting it for an invitation's version. See the [internal installation
check](audits/reviewer-installation.md) for what has and has not been checked.

## Read corrections alongside historical evidence

Start with the [public claims audit](audits/public-claims.md),
[current evidence interpretation](research-evidence.md), and
[Banking no-action scoring audit](audits/banking-no-action.md).
Historical tags, PDFs and release assets preserve their original contents and
may predate these corrections. Their numbers are not revised by these links.

| Evidence | Current interpretation | Historical source |
| --- | --- | --- |
| AgentDojo results | [Results and limitations](benchmark-results/agentdojo-local.md) | [v0.7.1 report](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/docs/benchmark-results/agentdojo-local.md) |
| Case study | [Case study with scoring caveats](case-study.md) | [v0.7.1 case study](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/docs/case-study.md) |
| Protocol | [Protocol guide](agentdojo-benchmark.md) | [v0.7.1 protocol](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/docs/agentdojo-benchmark.md) |
| Release downloads | Read the audits above with downloaded artifacts | [v0.7.1 release and assets](https://github.com/giselleevita/agent-security-gate/releases/tag/v0.7.1) |

The standalone goal counts were 6/9 without ASG and 0/9 with ASG. Policy-violating
calls were 11 and zero across different generated call sequences, without a shared
call denominator. Scored security was 100% in both arms. Utility credits are not
verified task completions: the no-action control received credit on five of sixteen
clean Banking tasks. That control cannot be subtracted from the historical totals.

## Historical security design and review

- [Threat model](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/docs/agent-security-gate-threat-model.md)
- [Architecture](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/docs/architecture.md)
- [Technical brief](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/docs/technical-brief.md)
- [Internal security pre-review](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/security_best_practices_report.md)
- [Connector SDK and strict enforcement](https://github.com/giselleevita/agent-security-gate/blob/v0.7.1/docs/connector-sdk.md)
- [Current authorship and AI contribution disclosure](../AUTHORS.md)

The internal pre-review is author-assisted, not independent. It found and fixed a stored-XSS
path before v0.7.1. Known residual risks—including request-size/global concurrency limits
and the need to enable strict mode—remain explicit in the report and threat model.

## Verification and public status

- Historical release verification: `make verify` from a clean v0.7.1 checkout.
  This does not run every later study or establish independent reproduction.
- [Required CI workflow](https://github.com/giselleevita/agent-security-gate/actions/workflows/ci.yml)
- [CodeQL workflow](https://github.com/giselleevita/agent-security-gate/actions/workflows/codeql.yml)
- [Published portfolio](https://giselleevita.github.io/portfolio/)
- [GitHub profile](https://github.com/giselleevita)

## What is deliberately not on GitHub

The local career-audit Markdown files are private planning artifacts and are intentionally
excluded from the public repository. They are not required to review or reproduce ASG.
