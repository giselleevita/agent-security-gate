# Set up a reviewer checkout

Install Git and Python 3.11. Clone the repository and select the commit supplied with the review invitation. Run subsequent commands from the repository root.

```sh
git clone https://github.com/giselleevita/agent-security-gate.git
cd agent-security-gate
git checkout b583d71b9e75f3dda9a310cf283aa55087ae1f26
```

This commit matches the independent-review invitations. Use another explicitly recorded commit when reviewing newer changes.

On Windows PowerShell, create an environment and put its interpreter first for this shell. This avoids needing permission to run an activation script.

```powershell
py -3.11 -m venv .review-env
$env:PATH = (Resolve-Path .review-env/Scripts).Path + [IO.Path]::PathSeparator + $env:PATH
python -V
```

On Linux or macOS, use

```sh
python3.11 -m venv .review-env
. .review-env/bin/activate
python -V
```

Install the offline review dependencies and check them.

```sh
python -m pip install httpx==0.29.0 pytest==9.0.3
python -m pip check
```

Then follow the commands in the selected study guide. Keep `--noconftest` for these isolated tests because the application test fixtures require Linux services. Offline checks read saved evidence and do not run inference. MCP and AgentDojo checks have separate dependencies documented in their guides.

Fresh inference additionally needs Docker Compose with Linux containers, a running local Ollama instance and the exact model digests named by the study. Python package installation and initial image/model downloads need internet access. Installation time depends on the machine and cache.

Use a separate Compose project and an unused loopback port as specified in the study guide. Wait for services to start before checking readiness. With current Compose versions, `docker compose up -d --build --wait --wait-timeout 180` waits for container startup and configured health checks. Still run the guide's HTTP readiness check. If it fails, inspect `docker compose ps` and local `docker compose logs gateway opa`. Sanitize logs before sharing them.
