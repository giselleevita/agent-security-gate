# Reusing ASG components

If a gateway already runs elsewhere, start with the Python client. It makes HTTP requests and leaves policy evaluation, approvals and grant storage to the service.

| Need | Entry point | What runs on the client |
| --- | --- | --- |
| Check a proposed call | [AsgClient.decide](../asg_sdk/__init__.py) | Python 3.11+ and HTTPX. The caller handles the returned decision. |
| Read a document or request a URL through ASG | AsgClient.docs_read or AsgClient.http_get | The client asks for a decision and forwards the audit ID to the tool endpoint on allow. |
| Wrap an existing callable | GatedTool or AsgClient.guard | The application owns the callable. Its backend must validate grants if independent enforcement is required. |
| Adapt a framework's tool calls | [ToolCallAuthorizer and OpaToolCallAuthorizer](../adapters/tool_authorization.py) | The shared adapter translates principal, arguments and run context into an SDK request. Framework runtimes are separate dependencies. |
| Operate the service | [Gateway architecture](architecture.md) | The operator deploys the service, policy engine, shared state and tool endpoints. |
| Reproduce research | [AgentDojo guide](agentdojo-benchmark.md) | A separate, pinned evaluation environment. Keep it outside the client environment. |

## Check the client in isolation

Run these commands from a source checkout with Python 3.11 or later. The repository root must remain on the Python import path. The root package installation includes the server dependencies. There is no separate SDK distribution in this checkout.

```sh
python -m venv .venv-client
source .venv-client/bin/activate
python -m pip install "httpx>=0.27"
python -c "from asg_sdk import AsgClient; from adapters import OpaToolCallAuthorizer"
```

On Windows PowerShell, replace the activation line with `.\.venv-client\Scripts\Activate.ps1`. For an offline test after installation, add pytest and run the following from the same directory.

```sh
python -m pip install pytest
python -m pytest --noconftest -q tests/test_asg_sdk.py tests/test_client_boundary.py
```

The SDK tests use a mock HTTP transport. The boundary tests check direct imports and a simulated adapter request. The command skips the shared service fixtures. No gateway, database, model or API credentials are required. These checks do not verify a deployment.

## Responsibilities at the boundary

- **Client** — supply trusted caller context and preserve the intended operation. A decision alone performs no tool action. Handle refusal or approval without executing the operation.
- **Framework adapter** — translate the framework's call shape. The shared OPA adapter maps a failed decision request to denial. Its principal and arguments envelope differs from the built-in tools' flat context. Use the context expected by the target policy.
- **Operator** — configure [strict enforcement](connector-sdk.md#enforcement-modes-asg_enforce_mode), protect backend access and provision trusted identity, policy and storage. A Python wrapper alone cannot constrain a separate client.
- **Researcher** — use the [recorded protocol](../benchmark/agentdojo_protocol.json) for comparisons. The legacy [gateway facade](../gateway/pep.py) depends on benchmark code. Client applications should use the HTTP SDK.

See the [connector contract](connector-sdk.md) for request handling and the [research evidence](research-evidence.md) for measured coverage.
