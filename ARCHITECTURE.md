# Architecture Overview (`aegis-mcp-sandbox`)

This document describes the container boundaries, security invariants, and OWASP Agentic risk mitigations implemented across `aegis-mcp-sandbox` following the C4 model.

## C4 Level 2: Isolation Containers & Control Flow

```mermaid
flowchart TD
  Caller["Host Orchestrator"] -->|"1. Inspect Code"| AST["AstSafetyVerifier (RAM Only)"]
  AST -->|"2. Validate MCP Tool"| GW["McpAuditGateway (HMAC-SHA256 Chain)"]
  GW -->|"3. Build Namespace Cmd"| BWRAP["Bubblewrap Container (User/PID/Net/Mount)"]
  BWRAP -->|"4. Bootstrap Interpreter"| HOOK["PEP 578 sys.addaudithook + RLIMIT_CORE=0"]
  HOOK -->|"5. Execute Payload"| WORKER["Untrusted Workload"]
  WORKER -->|"Denied: subprocess / /etc / raw egress"| BLOCK["PermissionError Raised"]
```

## Core Security Invariants

1. **Irreversible Interpreter Lock (`PEP 578`):**
   Python 3.8+ provides `sys.addaudithook()`, which appends audit callbacks to a process-global immutable list. Once `install_audit_lock()` registers `_hook`, subsequent user code cannot remove or reorder it. Core dumps are disabled (`resource.RLIMIT_CORE = (0, 0)`) so memory-resident keys never write to disk on signal abort.
2. **Defense-in-Depth Against Native Extensions:**
   Because CPython audit hooks observe interpreter events rather than raw kernel syscalls inside already-loaded C libraries, `audit_hook.py` permanently blocks `ctypes.dlopen`, while `bwrap.py` strips `/bin` and `/usr/bin`, unshares network/PID/IPC/UTS namespaces, and isolates filesystem access at the Linux kernel mount layer.
3. **Path Prefix Boundary Normalization:**
   `_is_within_writable_prefix` resolves canonical paths via `os.path.abspath` and requires an exact match or a trailing directory separator boundary (`prefix + os.sep`), eliminating sibling-directory prefix bypasses (e.g., `/tmp/state_evil` bypassing `/tmp/state`).
4. **Tamper-Evident MCP Audit Chain (`OWASP ASI02 / ASI03`):**
   Every JSON-RPC `tools/call` evaluation computes `HMAC-SHA256(secret, canonical(seq, tool, decision, reason, prev_hash))`. `verify_audit_chain()` validates the entire sequence against constant-time `hmac.compare_digest` from the genesis anchor (`0 * 64`).
5. **Human-in-the-Loop (HITL) Gate:**
   Sensitive tools declare `requires_hitl=True`, returning `allowed=False, requires_hitl=True` so orchestrators pause execution until an operator explicitly approves the action.

## Module Inventory

| Module | Responsibility | External Dependencies |
| :--- | :--- | :--- |
| `aegis_sandbox/bwrap.py` | Linux namespace & `tmpfs` CLI builder | None (`os`, `pathlib`, `dataclasses`) |
| `aegis_sandbox/audit_hook.py` | `PEP 578` event policy & `RLIMIT_CORE` lock | None (`sys`, `resource`, `os`) |
| `aegis_sandbox/ast_verifier.py` | In-RAM Python AST gadget & depth checker | None (`ast`) |
| `aegis_sandbox/mcp_gateway.py` | MCP JSON-RPC validator, secret redactor, HMAC chain | None (`hmac`, `hashlib`, `json`, `re`) |
