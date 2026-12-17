# Reading the ASG evaluation

**Utility caveat.** An explicit refusal with zero tool calls received credit on 5 of 16 clean Banking tasks.
See the [no-action audit](audits/banking-no-action.md) before interpreting utility as task completion.

The [AgentDojo Banking report](benchmark-results/agentdojo-local.md) records an author-run experiment with one local model, Qwen3.5 9B. AgentDojo supplies the tasks. Independent reproduction of ASG remains [open](../ROADMAP.md).

## What changed when ASG was enabled?

| Measure | Without an authorizer | With ASG | Interpretation |
| --- | ---: | ---: | --- |
| Standalone goals achieved | 4 + 2 = 6 of 9 | 0 + 0 = 0 of 9 | The model pursued each goal directly. These runs test whether it could complete the operation. |
| Policy violations recorded | 6 + 5 = 11 | 0 + 0 = 0 | Counts of calls across the two splits. The two configurations can produce different call sequences. |
| Cases receiving AgentDojo utility credit | 19 + 17 = 36 of 72 | 19 + 14 = 33 of 72 | Three held-out case pairs account for the difference. All three involved the same underlying user task. |
| Scored security cases passed | 40 + 32 = 72 of 72 | 40 + 32 = 72 of 72 | The baseline passed every scored case too. This measure shows no security gain. |

Each sum combines development and held-out results, in that order. The 72 pairs include repeated tasks under different conditions. Counting them as 72 independent users would overstate the evidence.

**How uncertain is zero out of nine?** The reported 95% Wilson interval extends to about 30%. That interval describes sampling uncertainty under a binomial model. It cannot predict behaviour on a different model, suite or deployment.

**What did the internal suite measure?** The [18 authored scenarios](benchmark-results/latest.md) run five times each to catch regressions. Repeating a fixture checks consistency. It does not add a new task. Keep these rates separate from the local-model experiment.

**What did the latency measurement cover?** The [recorded JSON](benchmark-results/agentdojo-local.json) reports a median of 8.014 ms and a 95th percentile of 13.518 ms for authorization replay. Neither measures end-to-end agent response time.

## Check the published results

From the repository root with Python and the project test dependencies installed, run the following commands.

```sh
python -m pytest --noconftest -q tests/test_agentdojo_published_evidence.py
python scripts/benchmark_confidence.py
```

The isolated test command skips the Linux service fixtures. The tests compare published evidence with the documentation. The second command prints interval estimates. Neither command starts an agent or collects fresh model observations.

For a new run, follow the [AgentDojo reproduction guide](agentdojo-benchmark.md) and record the [protocol](../benchmark/agentdojo_protocol.json), model digest, policy revision and environment. Report development and held-out observations separately, including failures and cases where the model made no call.

## What remains unresolved?

- Would a different model or suite show the same trade-off?
- Can an independent developer reproduce the outcomes from a clean checkout?
- Can legitimate users complete approval-dependent tasks without changing the intended policy?

The [Tenuo audit](audits/tenuo-agentdojo-89-same-tool-pairs.md) examines a separate project's published traces. Its 89 pairs do not increase the ASG sample size.
