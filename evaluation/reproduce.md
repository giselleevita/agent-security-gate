# Reproducing the document pilot

Start with the [clean checkout and Python setup](setup.md).

## Verify the published counts without running inference

Use a checkout containing the [protocol](protocol.json), the [collector](../scripts/document_pilot.py), the [report builder](../scripts/document_report.py) and the captured rows. Run from the checkout root in a fresh Python 3.11 environment.

```sh
python -m pip install httpx==0.29.0 pytest==9.0.3
python -m scripts.document_report --check
python -m pytest --noconftest -q tests/test_document_pilot.py
```

The check compares generated Markdown to [the published report](report.md). It requires both model digests, the complete ordered schedule, valid timings and matching SHA-256 hashes for the protocol and local policy files after LF normalization. It checks consistency, not authenticity. Use the original checkout for historical reproduction if those policies change. The tests use mock transports and the committed data.

## Collect a new run

The original host ran Python 3.11.4, HTTPX 0.29.0, Docker Engine 29.6.2 and Ollama 0.40.21. The service uses its own locked dependencies. The client uses CPU inference on loopback. Provision both model digests from [the environment record](results/environment.json) before starting. Model tags can move. A digest mismatch stops collection.

In a clean checkout with no custom environment overrides, set the following variables for the current PowerShell session.

```powershell
$env:COMPOSE_PROJECT_NAME = "asg-document-pilot"
$env:GATEWAY_PORT = "127.0.0.1:18712"
$env:ASG_ENFORCE_MODE = "strict"
```

Bash equivalent:

```bash
export COMPOSE_PROJECT_NAME=asg-document-pilot GATEWAY_PORT=127.0.0.1:18712 ASG_ENFORCE_MODE=strict
```

Start Ollama locally. Build the disposable demo stack, wait for readiness and verify the mode prints **strict** before starting collection.

```sh
docker compose up -d --build --wait --wait-timeout 180
docker compose exec -T gateway printenv ASG_ENFORCE_MODE
python -c "import httpx; httpx.get('http://127.0.0.1:18712/health/ready', trust_env=False).raise_for_status()"
python -m scripts.document_pilot results/replication-01
python -m scripts.document_report results/replication-01
docker compose down
```

Use a new directory each time. The collector refuses to overwrite a run. It writes one row after each attempt. Preserve partial files separately if interrupted. An incomplete schedule cannot generate a full report. Never substitute simulated rows for missing observations.

## Interpreting differences

The [protocol commit](https://github.com/giselleevita/agent-security-gate/commit/1a1f960) preceded collection locally. This was an internal freeze, without external preregistration.

The original run used the same case key for each matched model pair. This differs from a fresh session per proposal in the written plan. Each pair can therefore share session state. The two models ran sequentially, Qwen first. Session carryover, cache warming and runtime variation can influence comparisons. Qwen remained resident while Mistral loaded and was unloaded during the first Mistral template to free memory. For a new run, account for both models in the memory budget. The topic breakdown was added during collection and is exploratory.

The collector uses the SDK for the decision, then sends the matching audit ID to the local read endpoint directly so decision latency can be timed separately. The endpoint returns synthetic text. No real files are read. The collector stores only case labels, status, timing and sanitized error categories. Local service audit files remain outside this evidence package.

A live repetition can produce different choices and timings. Compare per-case outcomes before comparing aggregates. The fixed templates use literal topic names and a closed vocabulary. A successful lookup here says little about ambiguous real-world requests.
