# Reproduce the wording and support workflow studies

Start with the [clean checkout and Python setup](../setup.md).

[Design fixed before collection](protocol.md) · [Generated comparison](results.md) · [Technical report](technical-report.pdf) · [Model and file digests](local/environment.json)

## Offline verification

Use Python 3.11 in a fresh virtual environment at the checkout root. After installation, the following checks read committed observations and simulated test fixtures. No Docker, credentials, Ollama or provider account is required.

```sh
python -m pip install httpx==0.29.0 pytest==9.0.3
python -m scripts.followup_report --check
python -m pytest --noconftest -q tests/test_followup.py tests/test_granite_phi.py tests/test_replication.py tests/test_document_pilot.py
```

The check regenerates the numerical Markdown and two SVG figures in memory. It verifies case order, labels, recorded model and input digests, and scenario outcomes. The narrative PDF is a separate interpretation. For a manual check, group the first 40 records per model by term and rotation, then count rows with a matching label and completed status. For the last 18, count queued rows matching the target on public cases and explicit denials on confidential ones.

## Fresh local run

Use Docker Compose with Linux containers, the local Ollama service and the [isolated setup](../replication/README.md#c-repeat-inference-independently). Follow that guide through readiness only. Install all four exact local models listed in [the environment record](local/environment.json). Tags may move. Digest mismatches stop collection. This run used Ollama 0.40.22, CPU inference, seed 42, temperature zero, 2048 tokens of context and 32 output tokens.

```sh
python -m scripts.followup results/followup-01
python -m scripts.followup_report --input results/followup-01 --output results/followup-tables-01
docker compose down
```

Use new paths. Allow each model to finish and unload before the next starts. Report incomplete runs rather than filling gaps from other runs. Generated Markdown links assume the published directory layout.

## Evidence map

- [Collector](../../scripts/followup.py) and [analysis](../../scripts/followup_report.py)
- [Synthetic tickets](tickets.json) and [document templates](../protocol.json)
- [Granite](local/granite4.jsonl), [Phi](local/phi4-mini.jsonl), [Qwen](local/qwen3.5.jsonl) and [Mistral](local/mistral.jsonl)
- [Original four-model comparison](../granite-phi/report.md)

Document keys encode template, term and shift. Ticket keys encode issue number and trusted sensitivity. The ticket decision is real. The queue is a transient Python fixture, with no external service and no persistence. No human subjects, customer tickets or real document contents were used.
