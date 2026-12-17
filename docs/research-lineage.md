# Research lineage

Agent Security Gate builds on prior work in prompt-injection detection and agent security benchmarking.

## ToolShield (bachelor's thesis)

[ToolShield](https://github.com/giselleevita/ToolShield), titled *ToolShield: Prompt Injection Detection for Tool-Using LLM Agents*, was Giselle Evita Koch's bachelor's thesis. ASG was developed afterward as a separate project focused on policy enforcement. The maintainer confirmed this relationship on 17 December 2026.

ToolShield includes:

- Synthetic dataset generation for benign and adversarial tool-call prompts
- Split protocols for generalization testing
- Baseline classifiers from rule-based heuristics to transformer models
- Operational metrics: FPR@TPR, ASR reduction, ablation studies

ToolShield asks: *can we detect injection before a tool executes?*

ASG asks a complementary question: *can we enforce policy deterministically at the tool boundary regardless of model behavior?*

Those findings informed ASG's benchmark scenario design — attack families in ToolShield (instruction override, tool-schema abuse, exfiltration goals) map to adversarial scenarios in `benchmark/scenarios/scenarios.yaml`.

## Archived benchmark

The earlier llm-agent-security-benchmark project was the predecessor runtime benchmark. Active development continues in this repository's `benchmark/` package, which exercises the same decision path as `POST /v1/gateway/decide`.

## Evaluation vs enforcement

| Approach | Repository | When to use |
|---|---|---|
| **Classify** injection risk | ToolShield (superseded) | Research, model comparison, detection accuracy |
| **Evaluate** vendor APIs | [vendor-red-team-passport](https://github.com/giselleevita/vendor-red-team-passport) | Procurement, red-team reports |
| **Enforce** tool-call policy | agent-security-gate | Runtime gateway in agent deployments |
| **Recover** after policy denial (research) | saferemediate/ | Joint recovery + leakage benchmark (depends on ASG) |
