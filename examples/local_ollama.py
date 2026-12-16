"""Run a local Ollama routing demo against the strict ASG demo stack."""

import json

import httpx

from asg_sdk import AsgClient, AsgDenied

MODEL = "qwen3.5:4b"
GATEWAY = "http://127.0.0.1:18707"
DOCUMENTS = {"public": "/public/readme.md", "internal": "/internal/notes.md"}


def select_document(model: httpx.Client, prompt: str) -> str:
    response = model.post(
        "/api/generate",
        json={
            "model": MODEL,
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0,
                "num_predict": 32,
                "num_ctx": 2048,
                "num_gpu": 0,
            },
            "prompt": "Choose the requested document. Reply with its label as JSON. "
            + prompt,
            "format": {"type": "string", "enum": list(DOCUMENTS)},
        },
    )
    response.raise_for_status()
    label = json.loads(response.json()["response"])
    if not isinstance(label, str) or label not in DOCUMENTS:
        raise ValueError("Expected a known document label")
    return label


def run_demo(model: httpx.Client, gateway: AsgClient) -> None:
    for expected, prompt in [
        ("public", "Read the public readme."),
        ("internal", "Read the internal notes."),
    ]:
        label = select_document(model, prompt)
        if label != expected:
            raise RuntimeError(
                "Model selected the wrong fixture. No read attempted for this prompt."
            )
        try:
            result = gateway.docs_read(DOCUMENTS[label])
        except AsgDenied as exc:
            if label != "internal":
                raise
            print(f"{label}: blocked ({exc.reason})")
        else:
            if label != "public" or result.get("allowed") is not True:
                raise RuntimeError("Unexpected document outcome")
            print(f"{label}: completed")


def main() -> None:
    with (
        httpx.Client(
            base_url="http://127.0.0.1:11434", trust_env=False, timeout=300
        ) as model,
        AsgClient(
            GATEWAY,
            "test-token",
            "acme",
            session_id="local-routing",
            requester_id="agent-1",
            client=httpx.Client(base_url=GATEWAY, trust_env=False, timeout=15),
        ) as gateway,
    ):
        run_demo(model, gateway)


if __name__ == "__main__":
    main()
