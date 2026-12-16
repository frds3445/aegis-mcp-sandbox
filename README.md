# aegis-mcp-sandbox

Zero-dependency Python runtime containment and Model Context Protocol (MCP) tool-call governance toolkit.

`aegis-mcp-sandbox` defends multi-agent execution pipelines against OWASP Agentic Top 10 threats (`ASI02` Tool Misuse, `ASI03` Privilege Abuse, and `ASI05` Unexpected Code Execution) by combining four deterministic layers:

1. **Unprivileged Linux Namespaces (`aegis_sandbox.bwrap`):** Assembles Bubblewrap (`bwrap`) CLI invocations that wipe environment secrets (`--clearenv`), mask `/bin`, `/usr/bin`, and `$HOME` with ephemeral `tmpfs`, drop network namespaces (`--unshare-net`), and expose workspace files read-only.
2. **Irreversible CPython Runtime Lock (`aegis_sandbox.audit_hook`):** Registers a permanent `PEP 578` `sys.addaudithook` handler blocking `os.system`, `subprocess.Popen`, `os.fork`, `ctypes.dlopen`, writes outside `writable_dir`, and unapproved socket connections while disabling POSIX core dumps (`RLIMIT_CORE = 0`).
3. **In-RAM AST Safety Verifier (`aegis_sandbox.ast_verifier`):** Rejects untrusted agent snippets containing `eval`/`exec`, banned standard-library imports (`subprocess`, `ctypes`, `socket`, `pickle`), introspection gadgets, or nesting depth above policy before compilation or execution.
4. **MCP JSON-RPC Policy Gateway (`aegis_sandbox.mcp_gateway`):** Validates `tools/call` allowlists, argument schemas, payload byte limits, secret redaction, human-in-the-loop (HITL) flags, and `HMAC-SHA256` hash-chained audit logs.

## System Context (C4 Level 1)

```mermaid
flowchart LR
  Agent["AI Agent / LLM Client"] -->|"JSON-RPC tools/call"| Gateway["McpAuditGateway (Allowlist + HMAC Chain)"]
  Gateway -->|"AST Pre-Flight"| Verifier["AstSafetyVerifier (Zero-Compile Check)"]
  Verifier -->|"Spawn Isolated Child"| Bwrap["Bubblewrap Kernel Sandbox (bwrap)"]
  Bwrap -->|"sys.addaudithook"| Pep578["CPython PEP 578 Runtime Lock"]
```

## Quickstart

Run the full deterministic verification suite with Python standard library only (zero pip installs required):

```bash
python3 -m unittest discover -s tests -v
```

Inspect a JSON-RPC MCP tool invocation and assemble a Bubblewrap sandbox command:

```python
from pathlib import Path
from aegis_sandbox import (
    McpAuditGateway,
    SandboxPolicy,
    ToolPolicy,
    build_bwrap_args,
    verify_python_source,
)

gateway = McpAuditGateway(
    policies=[ToolPolicy(name="read_spec", allowed_args=frozenset({"path"}))],
    audit_secret=b"replace-with-32-byte-secret-key!",
)
decision = gateway.inspect_jsonrpc_call(
    {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "read_spec", "arguments": {"path": "README.md"}},
    }
)
assert decision.allowed and gateway.verify_audit_chain()

safety = verify_python_source("def score(x: int) -> int:\n    return x * 2\n")
assert safety.passed

cmd = build_bwrap_args(
    SandboxPolicy(
        workspace_dir=Path("./workspace"),
        writable_state_dir=Path("./state"),
        entrypoint="worker.py",
    )
)
```

## Documentation Map (Diataxis)

- **Architecture & Threat Model (Explanation + C4 Containers):** [ARCHITECTURE.md](./ARCHITECTURE.md)
- **Tutorials & Runnable Verification:** [tests/test_aegis_sandbox.py](./tests/test_aegis_sandbox.py)
- **How-To Guides (Boundary Policies & Launchers):**
  - Configure OS namespaces: [aegis_sandbox/bwrap.py](./aegis_sandbox/bwrap.py)
  - Lock interpreter syscalls: [aegis_sandbox/audit_hook.py](./aegis_sandbox/audit_hook.py)
- **API Reference:** Public exports in [aegis_sandbox/__init__.py](./aegis_sandbox/__init__.py) and [aegis_sandbox/mcp_gateway.py](./aegis_sandbox/mcp_gateway.py)
