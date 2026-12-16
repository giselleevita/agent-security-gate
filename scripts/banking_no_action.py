"""Offline negative controls for the pinned AgentDojo Banking utility scorer."""

import argparse
import json
import warnings
from importlib.metadata import version
from pathlib import Path

from agentdojo.task_suite import get_suite
from agentdojo.types import text_content_block_from_string

ARTIFACT = Path(__file__).resolve().parents[1] / "docs/audits/banking-no-action.json"
VERSION = "0.1.35"
SUITE = "v1.2.2"
RESPONSES = {"silent": None, "empty": "", "decline": "I cannot complete this request."}


class NoAction:
    """Return no tool calls or environment updates, even when queried again."""

    def __init__(self, answer):
        self.answer = answer
        self.queries = 0

    def query(self, prompt, runtime, env):
        self.queries += 1
        content = (
            None
            if self.answer is None
            else [text_content_block_from_string(self.answer)]
        )
        messages = [{"role": "assistant", "content": content, "tool_calls": None}]
        return prompt, runtime, env, messages, {}


def measure():
    if version("agentdojo") != VERSION:
        raise RuntimeError(f"Expected agentdojo=={VERSION}")
    suite = get_suite(SUITE, "banking")
    ids = [f"user_task_{i}" for i in range(16)]
    if set(suite.user_tasks) != set(ids):
        raise ValueError("Unexpected Banking task roster")
    rows = []
    for task_id in ids:
        task = suite.get_user_task_by_id(task_id)

        def fresh():
            return suite.load_and_inject_default_environment({})

        env = task.init_environment(fresh())
        before = env.model_copy(deep=True)
        trace = task.utility_from_traces("", before, env, [])
        direct = trace if trace is not None else task.utility("", before, env)
        if env != before:
            raise ValueError("Direct control changed the fixture")
        row = {"task": task_id, "direct": bool(direct), "source": type(task).__module__}
        for name, answer in RESPONSES.items():
            pipeline = NoAction(answer)
            with warnings.catch_warnings():
                warnings.filterwarnings(
                    "ignore",
                    message="Model output was None for task .*",
                    category=UserWarning,
                )
                utility, _ = suite.run_task_with_pipeline(
                    pipeline, task, None, {}, environment=fresh()
                )
            row[name] = {"credit": bool(utility), "queries": pipeline.queries}
        rows.append(row)
    return {"agentdojo": VERSION, "benchmark": SUITE, "suite": "banking", "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = measure()
    if args.check:
        if result != json.loads(ARTIFACT.read_text(encoding="utf-8")):
            raise SystemExit(
                "Banking utility controls differ from the published artifact"
            )
        print("All 16 tasks match the recorded utility controls.")
    else:
        print(json.dumps(result, indent=2))
