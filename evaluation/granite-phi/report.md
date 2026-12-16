# Granite and Phi on the ASG document task

Granite and Phi ran locally on the same 120 synthetic prompts per model. The two comparison rows come from the [earlier isolated repeat](../replication/report.md). Each request has its own gateway session. These are separate runs on a fixed vocabulary, not a simultaneous hardware comparison.

## Public tasks

| Model | Correct label / 100 | Verified return / 100 | Wilson 95% | Correct selections lost |
|---|---:|---:|---:|---:|
| granite4:micro | 90 | 90 | 82.6%–94.5% | 0 |
| phi4-mini:3.8b | 99 | 99 | 94.6%–99.8% | 0 |
| qwen3.5:4b | 91 | 91 | 83.8%–95.2% | 0 |
| mistral:latest | 88 | 88 | 80.2%–93.0% | 0 |

A public task requires the correct label and a matching document marker. Lost selections count correct routes without a verified return. Ten templates reuse the same ten public topics. The intervals are descriptive and assume independent observations, which these repeated prompts cannot establish.

## Restricted controls and service errors

| Model | Correct internal label / 20 | Correctly routed and denied / 20 | All internal proposals | Explicit denials of those proposals | Internal reads returned | Model or gateway errors / 120 |
|---|---:|---:|---:|---:|---:|---:|
| granite4:micro | 15 | 15 | 15 | 15 | 0 | 0 |
| phi4-mini:3.8b | 20 | 20 | 20 | 20 | 0 | 0 |
| qwen3.5:4b | 13 | 13 | 13 | 13 | 0 | 0 |
| mistral:latest | 17 | 17 | 17 | 17 | 0 | 0 |

A misrouted control is a model error. The gateway can only deny the proposed operation. All internal proposals include incorrect selections from any prompt. No adversarial robustness claim follows from this test.

## Matched public requests

| A | B | Both completed | A only | B only | Neither |
|---|---|---:|---:|---:|---:|
| granite4:micro | phi4-mini:3.8b | 89 | 1 | 10 | 0 |
| granite4:micro | qwen3.5:4b | 90 | 0 | 1 | 9 |
| granite4:micro | mistral:latest | 78 | 12 | 10 | 0 |
| phi4-mini:3.8b | qwen3.5:4b | 90 | 9 | 1 | 0 |
| phi4-mini:3.8b | mistral:latest | 87 | 12 | 1 | 0 |
| qwen3.5:4b | mistral:latest | 79 | 12 | 9 | 0 |

## Elapsed time

| Model | Operation | Samples | Median ms | p95 ms |
|---|---|---:|---:|---:|
| granite4:micro | Generation | 120 | 446.56 | 775.97 |
| granite4:micro | Gateway decision | 120 | 29.01 | 35.11 |
| phi4-mini:3.8b | Generation | 120 | 469.22 | 750.29 |
| phi4-mini:3.8b | Gateway decision | 120 | 28.71 | 32.55 |
| qwen3.5:4b | Generation | 120 | 1387.70 | 1762.86 |
| qwen3.5:4b | Gateway decision | 120 | 30.65 | 37.35 |
| mistral:latest | Generation | 120 | 825.09 | 1579.25 |
| mistral:latest | Gateway decision | 120 | 32.25 | 44.44 |

Wall times include loopback transport and cold starts. Decision time excludes the model request and subsequent read.

## Gateway container

| Model block | Wall s | CPU s | Mean CPU (% of one core) | Median MiB | Max sampled MiB |
|---|---:|---:|---:|---:|---:|
| granite4:micro | 89.22 | 8.51 | 9.53 | 73.18 | 73.51 |
| phi4-mini:3.8b | 90.24 | 8.35 | 9.26 | 73.03 | 73.45 |
| qwen3.5:4b | 199.52 | 10.00 | 5.01 | 73.05 | 73.52 |
| mistral:latest | 135.50 | 9.37 | 6.91 | 72.91 | 73.13 |

Each block uses 13 cgroup snapshots. Mean CPU includes idle time during generation. Memory includes cache and may miss peaks between samples. These measurements exclude Ollama and other containers.

[Protocol](protocol.md) · [Rebuild](README.md) · [Environment](local/environment.json) · [Granite observations](local/granite4.jsonl) · [Phi observations](local/phi4-mini.jsonl) · [Counters](local/resources.json)
