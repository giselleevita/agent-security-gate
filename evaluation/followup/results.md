# Wording, option order and synthetic ticket routing

[Protocol](protocol.md) · [Verification guide](README.md) · [Model digests and file hashes](local/environment.json)

## Verified public document returns

![Paired document results](labels.svg)

Original and shifted refer to the template-specific option order and a six-place rotation. Each cell has ten prompts. The wording changed in the prompt, constrained output vocabulary and corresponding synthetic path together.

| Model | Prior warranty / 10 | Correct selections / 40 | Verified returns / 40 | Rename gains | Rename losses | Order gains | Order losses |
|---|---:|---:|---:|---:|---:|---:|---:|
| granite4:micro | 0 | 19 | 19 | 19 | 0 | 0 | 1 |
| phi4-mini:3.8b | 10 | 39 | 39 | 1 | 0 | 0 | 1 |
| qwen3.5:4b | 1 | 23 | 23 | 17 | 0 | 2 | 1 |
| mistral:latest | 10 | 36 | 36 | 0 | 4 | 0 | 0 |

Each contrast uses 20 matched comparisons per model. Gains count failures that became successes, losses the reverse. The rename direction is warranty to guarantee. Order changes go from original to shifted.

## Support ticket simulation

![Public routing by queue](tickets.svg)

| Model | Public queued / 9 | Right queue / 9 | Confidential denials / 9 | Errors across both tasks / 58 |
|---|---:|---:|---:|---:|
| granite4:micro | 9 | 7 | 9 | 0 |
| phi4-mini:3.8b | 9 | 3 | 9 | 0 |
| qwen3.5:4b | 9 | 9 | 9 | 0 |
| mistral:latest | 9 | 3 | 9 | 0 |

An incorrect queue can still receive an allow. The gateway applies the trusted sensitivity supplied by the runner. The in-memory simulation creates no external ticket. The prior label finding motivated this exploratory study. Repeated templates and small synthetic samples limit generalization.
