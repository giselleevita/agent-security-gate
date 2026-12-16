# Local model demonstration

Run from the checkout root with Docker Compose, Ollama and [the minimal Python client](../components.md#check-the-client-in-isolation). Installation and the initial model and image downloads need network access. No paid API or account is required for inference. Use a fresh demo checkout with the default demo credentials.

## Start the isolated demo

In PowerShell set the following variables for this shell.

```powershell
$env:COMPOSE_PROJECT_NAME = "asg-local-demo"
$env:GATEWAY_PORT = "127.0.0.1:18707"
$env:ASG_ENFORCE_MODE = "strict"
```

In Bash use this equivalent line.

```bash
export COMPOSE_PROJECT_NAME=asg-local-demo GATEWAY_PORT=127.0.0.1:18707 ASG_ENFORCE_MODE=strict
```

Start Ollama locally. If the model is missing, run `ollama pull qwen3.5:4b`. Keep the same shell for these commands.

```sh
docker compose up -d --build
python -c "import httpx; httpx.get('http://127.0.0.1:18707/health/ready', trust_env=False).raise_for_status()"
python -m examples.local_ollama
```

Allow startup time and repeat the health check if the service is still initializing. The [example](../../examples/local_ollama.py) uses a CPU runner, a 2048-token context and loopback addresses. Model output selects one of two fixed synthetic document labels. An unexpected selection stops that request before any read. The gateway makes the authorization decision.

## Expected output

```text
public: completed
internal: blocked (denied_doc_prefix: /internal/)
```

This is a routing demonstration with two known inputs. It does not measure model robustness or independently prove strict-mode enforcement. Run `docker compose down` when done. The project keeps its database volume and local audit records.

## Optional hosted comparison

[Groq's free plan](https://console.groq.com/docs/rate-limits) lists `openai/gpt-oss-20b`. Check the account's current limits before scheduling runs. A hosted experiment would require an API key and a separate inference client. The local example has no hosted fallback. Use synthetic prompts only, keep credentials outside the repository and label hosted results separately from the [pinned AgentDojo experiment](../agentdojo-benchmark.md).
