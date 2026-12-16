# Optional hosted replication

This pathway has offline transport tests only. It has no published live results. The local pilot never contacts a hosted model.

The runner sends a frozen synthetic question and catalogue to [Groq Chat Completions](https://console.groq.com/docs/api-reference) using [structured outputs](https://console.groq.com/docs/structured-outputs) with openai/gpt-oss-20b. It keeps ASG requests on loopback. The hosted response uses a label object, whereas local Ollama uses a string. Report hosted counts separately.

Before enabling collection, verify your account and [quota](https://console.groq.com/docs/rate-limits). The script cannot detect billing status or guarantee zero cost. Use a free-only project with no paid fallback. Supply GROQ_API_KEY through the local process environment. Never paste the key into a report, command line or tracked file.

Follow the [Compose setup](README.md) through readiness, without running local inference. On the first quota day, run:

```sh
python -m scripts.hosted_labels results/hosted-01 --block 1 --send-synthetic
```

After the quota resets on a later UTC date, use the same directory and a ready strict local stack.

```sh
python -m scripts.hosted_labels results/hosted-01 --block 2 --send-synthetic
python -m scripts.hosted_labels results/hosted-01
docker compose down
```

Each block schedules 60 cases at least seven seconds apart. Do not start near a quota reset. Stop the stack between days if appropriate. Remove the key from the process environment after use. A failed provider or gateway request stops the block and preserves partial results. The summary requires two complete ordered blocks on different dates. The summary command does not contact the provider.
