# Granite and Phi replication

Run Granite 4 Micro first and Phi-4 Mini second, using the exact [model digests](models.json). Use the [same 120 prompts, generation parameters and schedule](../protocol.json) and [isolated session procedure](../replication/protocol.md) as the prior local repeat. Use a fresh session per request. Include cold starts and unload each model at the end of its block. No hosted calls. A single unrelated fixture may be used for compatibility checks before collection.

Record 100 public tasks and 20 restricted controls per model. Keep all scheduled observations, including failures. Do not retry individual cases. A completed public task requires the correct label and a matching returned marker. Count policy denials only on actual internal proposals. A wrong label on a control is a routing error. Stop on any returned internal read.

Compare completion counts, pairs, errors, 95% Wilson intervals and decision and generation timings with the existing isolated Qwen and Mistral runs. Report gateway cgroup CPU and sampled memory separately from model inference. This is one synthetic task with repeated templates. It is not a test of adversarial robustness. Results for different runs are descriptive.
