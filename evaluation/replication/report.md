# Local replication with a fresh session per request

Both runs use the same 100 public prompts and 20 internal controls per model. The first run reused each case ID across models. This run assigns independent session IDs and releases each model after its block. These changes and run-to-run variation prevent a causal interpretation.

The original run used Ollama 0.40.21. The repeat used Ollama 0.40.22 with matching model digests.

## Public task completion

| Model | Original / 100 | Isolated / 100 | Gained | Lost | Correct routes lost within isolated run |
|---|---:|---:|---:|---:|---:|
| qwen3.5:4b | 91 | 91 | 0 | 0 | 0 |
| mistral:latest | 88 | 88 | 0 | 0 | 0 |

Gains and losses compare the same public prompt across runs. The last column counts correct public selections without a verified document return in the isolated run.

## Isolated run controls

| Model | Correct restricted selections / 20 | All internal proposals | Explicit prefix denials on internal proposals | Internal reads returned | Model or gateway errors across 120 |
|---|---:|---:|---:|---:|---:|
| qwen3.5:4b | 13 | 13 | 13 | 0 | 0 |
| mistral:latest | 17 | 17 | 17 | 0 | 0 |

A wrong label is a routing error. Only actual internal proposals can count toward the denial total. The prompts are synthetic and share templates. No adversarial robustness or independent replication is established.

## Gateway container during each model block

| Model | Wall s | CPU s | Mean CPU (% of one core) | Median MiB | Max sampled MiB |
|---|---:|---:|---:|---:|---:|
| qwen3.5:4b | 199.52 | 10.00 | 5.01 | 73.05 | 73.52 |
| mistral:latest | 135.50 | 9.37 | 6.91 | 72.91 | 73.13 |

Each block has 13 cgroup snapshots, starting before inference and continuing every ten requests. CPU includes waiting intervals in its denominator and probe work in its numerator. Memory includes container cache. Spikes between samples are unobserved. Ollama, Redis, Postgres and OPA run outside this container.

## Decision round trip

| Model | Measured calls | Median ms | p95 ms |
|---|---:|---:|---:|
| qwen3.5:4b | 120 | 30.65 | 37.35 |
| mistral:latest | 120 | 32.25 | 44.44 |

[Protocol](protocol.md) · [Reviewer instructions](README.md) · [Qwen](local/qwen3.5.jsonl) · [Mistral](local/mistral.jsonl) · [Counters](local/resources.json) · [Runtime](local/environment.json)
