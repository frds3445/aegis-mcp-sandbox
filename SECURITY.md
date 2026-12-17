# Security Policy

## Scope

This repository implements process-level containment using Linux user/PID/IPC/UTS namespaces (bubblewrap), a CPython PEP-578 runtime audit hook, and a static AST verifier for Python modules executed inside an untrusted Model Context Protocol (MCP) boundary.

## Supported Versions

Only the current tip of the `main` branch receives security updates.

## Reporting a Vulnerability

Do not open public GitHub issues for security flaws, sandbox escapes, symlink bypasses, or interpreter audit-hook evasion paths.

Report security findings privately via GitHub Private Vulnerability Reporting on this repository or by writing to `frds3445@gmail.com` / `security@kalopsia.me`. Include the affected module (`bwrap.py`, `audit_hook.py`, `ast_verifier.py`, or `mcp_gateway.py`), reproduction input, Python runtime version, and expected kernel/process boundary.

Initial triage acknowledgement is sent within 72 hours. Validated boundary bypasses are patched alongside regression tests before public disclosure.
