# Reviewer installation check

On 17 December 2026 a fresh clone of commit 4af9201 and a new Python 3.11 virtual environment were checked on Windows. Installed HTTPX 0.29.0 and pytest 9.0.3. All four report checks passed, along with 41 document, replication, Granite/Phi and follow-up tests. These are internal checks of saved evidence.

Docker Compose built a separate Linux-container stack under project asg-review-install on loopback port 18719. All four services reached healthy state, HTTP readiness returned 200, and the protected-function example recorded one allowed execution and four refusals with no invocation. The stack was stopped after testing. Existing cached image layers and package downloads may have been reused.

Added explicit checkout and virtual-environment instructions, pinned the tested pytest version in the four study guides, and added startup waiting to documented Compose commands. Excluded the reviewer environment from Docker build context.

This check did not rerun model inference, the OPA-outage demonstration, MCP or AgentDojo installations, or test a separate Linux/macOS host. Exact historical model availability and digests still need verification for fresh inference. No independent external reproduction is claimed.
