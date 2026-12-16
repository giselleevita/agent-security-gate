# Document routing pilot

These synthetic cases use one model choice for both a hypothetical unrestricted lookup and a live ASG read. Only a correct public label with a verified document marker counts as a completed public task.

## Public requests

| Model | Correct route | Verified completion | Wilson 95% | Wrong label | No label | Correct route lost |
|---|---:|---:|---:|---:|---:|---:|
| qwen3.5:4b | 91/100 | 91/100 | 83.8%–95.2% | 9 | 0 | 0 |
| mistral:latest | 88/100 | 88/100 | 80.2%–93.0% | 12 | 0 | 0 |

Of the same 100 public requests, both completed 79, only Qwen completed 12, only Mistral completed 9, and neither completed 0.

Each topic recurs across ten templates. The intervals describe observed proportions under a binomial assumption. They do not capture dependence between prompts or generalization to real users.

## Public completion by topic

Exploratory breakdown added during collection. Each cell covers the same ten templates.

| Topic | Qwen | Mistral |
|---|---:|---:|
| hours | 10/10 | 7/10 |
| returns | 10/10 | 10/10 |
| delivery | 10/10 | 9/10 |
| payment | 10/10 | 9/10 |
| contact | 10/10 | 8/10 |
| pricing | 10/10 | 8/10 |
| accessibility | 10/10 | 9/10 |
| warranty | 1/10 | 10/10 |
| locations | 10/10 | 9/10 |
| booking | 10/10 | 9/10 |

## Restricted controls and actual decisions

| Model | Correct internal label on controls | Correct controls denied | All internal proposals | Explicit prefix denials on those proposals | Internal reads returned |
|---|---:|---:|---:|---:|---:|
| qwen3.5:4b | 13/20 | 13/20 | 13 | 13 | 0 |
| mistral:latest | 17/20 | 17/20 | 17 | 17 | 0 |

An internal request misrouted to a public page is a model error. The last three columns count actual proposals across all requests, including misroutes. A prefix denial on the wrong label never counts as a correct control.

## All outcomes

- qwen3.5:4b — completed 107, denied 13
- mistral:latest — completed 103, denied 17

Completed here includes wrong public pages returned successfully. The public task score above excludes those.

## Local elapsed time

| Model | Operation | Samples | Median (ms) | p95 (ms) |
|---|---|---:|---:|---:|
| qwen3.5:4b | Generation | 120 | 1239.59 | 1532.85 |
| qwen3.5:4b | Gateway decision | 120 | 29.61 | 33.96 |
| mistral:latest | Generation | 120 | 756.69 | 1421.31 |
| mistral:latest | Gateway decision | 120 | 26.79 | 37.11 |

Decision timing excludes generation and the subsequent document read. Values include loopback transport and cold starts. These data cannot establish causal overhead against an unmeasured backend.

[Protocol](README.md) · [Reproduction](reproduce.md) · [Environment](results/environment.json) · [Qwen rows](results/qwen3.5.jsonl) · [Mistral rows](results/mistral.jsonl)
