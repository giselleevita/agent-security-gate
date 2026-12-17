# Reproduce the Granite and Phi comparison

Start with the [clean checkout and Python setup](../setup.md).

[Read the comparison](report.md) · [Study plan](protocol.md) · [Model identifiers](models.json)

## Check the records offline

From a checkout of this revision, use a Python 3.11 virtual environment. After installing the two packages, the checks need no model or network access.

```sh
python -m pip install httpx==0.29.0 pytest==9.0.3
python -m scripts.granite_phi_report --check
python -m pytest --noconftest -q tests/test_granite_phi.py tests/test_document_pilot.py tests/test_replication.py
```

The check loads the archived [isolated comparison](../replication/local/) and the [new run](local/). It verifies model digests against their respective pins, case order, timing fields, protocol and policy hashes, and resource samples. A successful rebuild verifies consistency of the files. It does not independently reproduce inference.

## Run fresh inference

Use a dedicated local Ollama instance and the strict Docker Compose setup in [the isolated review guide](../replication/README.md#c-repeat-inference-independently). Follow that guide through gateway readiness on port 18712. Instead of the Qwen and Mistral collection commands, run these from the repository root in the same shell.

```sh
ollama pull granite4:micro
ollama pull phi4-mini:3.8b
python -m scripts.document_pilot --granite-phi results/granite-phi-01
python -m scripts.granite_phi_report results/granite-phi-01
docker compose down
```

The model tags can move. A digest mismatch stops collection. The original host used Ollama 0.40.22, CPU inference, Q4_K_M weights, a 2048-token context and seed 42. A separate color-label compatibility check preceded collection. Both models were unloaded before the study and after their respective blocks.

Use a new output directory each time. The collector writes one sanitized row per attempt, releases each model and samples the gateway container every ten observations. Preserve partial records and report missing results. Do not mix individual observations from different runs. The comparison command prints Markdown and leaves the published report unchanged. Its relative links refer to the committed evidence.
