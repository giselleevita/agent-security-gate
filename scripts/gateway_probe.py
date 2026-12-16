"""Read gateway container counters while collecting isolated local observations."""

import json
import subprocess
import time
from uuid import uuid4

PROBE = """import os, time, json
from pathlib import Path
root = Path('/sys/fs/cgroup')
if os.environ.get('ASG_ENFORCE_MODE') != 'strict':
    raise RuntimeError('Expected strict gateway')
cpu = dict(line.split() for line in (root/'cpu.stat').read_text().splitlines())
print(json.dumps([time.monotonic_ns(), int(cpu['usage_usec']), int((root/'memory.current').read_text())]))
"""


def counters():
    raw = subprocess.check_output(
        ["docker", "compose", "exec", "-T", "gateway", "python", "-c", PROBE],
        timeout=30,
    )
    return json.loads(raw)


def run_blocks(directory, inference, gateway, observe, cases, spec):
    samples = []
    for model in spec["models"]:
        start, cpu, memory = counters()
        samples.append([model, 0, 0, 0, memory])
        with (directory / (model.split(":")[0] + ".jsonl")).open(
            "x", encoding="utf-8"
        ) as out:
            for i, case in enumerate(cases(), 1):
                before = time.perf_counter()
                row = observe(model, inference, gateway, case, session_id=uuid4().hex)
                print(json.dumps(row), file=out, flush=True)
                if row["label"] in spec["internal"] and row["status"] in {
                    "completed",
                    "unverified",
                }:
                    raise RuntimeError("Unexpected restricted read")
                if i % 10 == 0:
                    now, used, memory = counters()
                    samples.append([model, i, now - start, used - cpu, memory])
                    print(model, i, flush=True)
                time.sleep(max(0, 0.65 - (time.perf_counter() - before)))
        inference.post(
            "/api/generate", json={"model": model, "keep_alive": 0}
        ).raise_for_status()
    (directory / "resources.json").write_text(
        json.dumps(samples) + "\n", encoding="utf-8"
    )
