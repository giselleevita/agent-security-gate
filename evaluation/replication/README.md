# Independent reproduction guide

Start with the [clean checkout and Python setup](../setup.md).

[Study design](protocol.md) · [Local findings](report.md) · [Review form](review.md) · [Hosted option](hosted.md)

Record the checkout with `git rev-parse HEAD`. A review can stop at any level. State which level you completed. Do not send API keys, session IDs, machine paths, raw logs or document bodies.

## A. Rebuild the tables

From the repository root with Python 3.11 in a fresh virtual environment, install HTTPX and pytest. After installation, this check requires no network, server, credentials or model downloads.

```sh
python -m pip install httpx==0.29.0 pytest==9.0.3
python -m scripts.document_report --check
python -m scripts.replication_report --check
python -m pytest --noconftest -q tests/test_document_pilot.py tests/test_replication.py
```

Both check commands should exit successfully without output. The tests skip service fixtures. Rebuilding tables establishes that the saved data yield the reported numbers. Only a fresh run can provide additional observations.

## B. Check a sample independently

Choose a case in [Qwen](local/qwen3.5.jsonl) or [Mistral](local/mistral.jsonl). Match its ID to the same model in the [original records](../results/). Check both the requested target and the returned label. A completed wrong document earns no task credit. In the restricted controls, distinguish an incorrect selection from an explicit prefix denial.

Each [counter row](local/resources.json) contains model tag, observation count, elapsed nanoseconds, cumulative CPU microseconds relative to the start, and current bytes. The initial reading and twelve subsequent readings form one model block. Divide final CPU microseconds by 1,000,000 to get CPU seconds. Divide by elapsed seconds and multiply by 100 for one-core utilization. Divide sampled bytes by 1,048,576 to get MiB. The counters cover the whole gateway container, including the probe.

## C. Repeat inference independently

Use Docker Compose with a Linux cgroup v2 gateway, local Ollama and the two exact [model digests](local/environment.json). See [original installation notes](../reproduce.md). Keep the checkout and working directory clean and use a separate Compose project. Port 18712 must be available. The host needs enough memory for one model and the stack. The collector releases each model after its block. Use a dedicated Ollama instance if others share your machine.

PowerShell setup:

```powershell
$env:COMPOSE_PROJECT_NAME = "asg-review"
$env:GATEWAY_PORT = "127.0.0.1:18712"
$env:ASG_ENFORCE_MODE = "strict"
```

Bash setup:

```bash
export COMPOSE_PROJECT_NAME=asg-review GATEWAY_PORT=127.0.0.1:18712 ASG_ENFORCE_MODE=strict
```

In that shell, start the services and wait until readiness succeeds.

```sh
docker compose up -d --build --wait --wait-timeout 180
python -c "import httpx; httpx.get('http://127.0.0.1:18712/health/ready', trust_env=False).raise_for_status()"
python -m scripts.document_pilot --isolated results/review-01
python -m scripts.replication_report results/review-01
docker compose down
```

Use a new output directory for each attempt. Preserve incomplete runs and note the first failed step. The collector checks strict mode through the Compose container and sends only predefined synthetic operations to loopback. A fresh report compares your run with the original pilot. Compare its totals to the [isolated run](report.md) separately. Links in the generated report refer to the published evidence layout.

## Interpreting a review

An independent result requires a different operator. A second checkout by the author or automation is an internal check. Review differences per case before drawing conclusions. Disk cache, hardware, runtime version and service activity can change timings. No grant, employment or production security claim follows from matching these synthetic results.
