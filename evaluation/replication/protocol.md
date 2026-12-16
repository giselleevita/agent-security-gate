# Isolated replication protocol

Freeze before collection. Retain the [original schedule and scoring](../README.md), pinned model digests, model order, synthetic data and strict local service. Change the session assignment to a new random UUID for each request. Preserve case IDs for pairing. Record no session identifiers. Release each local model after its block. These runtime differences preclude attributing changes solely to isolation.

Read Linux cgroup v2 usage_usec and memory.current inside the gateway container before and after each block of 10 observations. Report CPU seconds and percent of one logical core over the elapsed interval, plus median and maximum sampled memory in MiB. Include model waiting time and the cost of the probe process. Exclude the separate inference, database, Redis and OPA processes. Sample maxima are lower bounds on peaks. No production capacity or per-request CPU claims.

Compare public completions and lost correct routes against the first run, paired by model and case. Retain model failures and gateway failures. Report explicit denials only against actual internal proposals. The collector stops on any returned internal read. No selective retries. Preserve incomplete runs outside the published record.

Hosted replication is separate. Use only these 120 synthetic prompts and public labels with GPT-OSS 20B on Groq in two consecutive 60-case blocks on different quota days. Use constrained JSON with a single label field. Keep gateway calls on loopback. Report the hosted run separately because inference and output constraints differ. No fallback or automatic retries.
