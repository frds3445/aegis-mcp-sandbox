# aegis-mcp-sandbox

[![CI](https://github.com/frds3445/aegis-mcp-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/frds3445/aegis-mcp-sandbox/actions/workflows/ci.yml)

Process containment, static AST verification, and CPython PEP-578 runtime audit hooks for isolating untrusted Python tool execution behind a fail-closed Model Context Protocol (MCP) boundary.

## Security Controls Implemented

| Layer | Module | Enforcement Rule |
| :--- | :--- | :--- |
| Static AST gate | `aegis_sandbox/ast_verifier.py` | Rejects restricted module imports (`os`, `subprocess`, `socket`, `ctypes`, `importlib`, `builtins`), attribute traversal into dunder chains, and dangerous dynamic calls (`eval`, `exec`, `compile`, `__import__`, `open`) before execution |
| Kernel CPython audit lock | `aegis_sandbox/audit_hook.py` | Installs an irreversible `sys.addaudithook` callback blocking `subprocess.Popen`, `os.system`, `ctypes.dlopen`, flag-matched `os.open` write masks (`O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`), dual-path mutations (`os.rename`, `os.link`, `os.symlink`), and resolved-realpath escapes outside `allowed_read_roots` |
| Linux namespace sandbox | `aegis_sandbox/bwrap.py` | Builds deterministic `bwrap` command vectors with `--unshare-user`, `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--die-with-parent`, `--new-session`, `--tmpfs /tmp`, read-only source mounts, clean environment variables filtering dynamic linker overrides (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`, `PYTHONINSPECT`, `PYTHONSTARTUP`), and leading-dash argument rejection on `entrypoint` |
| MCP gateway boundary | `aegis_sandbox/mcp_gateway.py` | Validates JSON-RPC schema bounds, size limits, and tool dispatch through a single fail-closed surface |

## Verification

```bash
python3 -m unittest discover -s tests -v
```

`tests/test_aegis_sandbox.py` runs 6 unit tests covering clean snippet AST acceptance, dunder/dynamic-call rejection, symlink escape rejection via `os.path.realpath`, write-flag `os.open` audit blocking, linker environment stripping in `build_bwrap_command`, and `--` dash flag injection rejection on container entrypoints.

## Operational Boundaries and Non-Goals

`sys.addaudithook` is irreversible once registered inside a Python interpreter process and intentionally assumes one isolated worker process per untrusted invocation; long-lived multi-tenant reuse of the same CPython PID is out of scope. Linux namespace flags require a kernel allowing unprivileged user namespaces (or AppArmor `bwrap` profile configuration on Ubuntu 24.04+). Static AST inspection protects against accidental or naive module loading inside the Python sandbox, while filesystem and network containment depend on the outer `bwrap` mount table and unshared network/namespace policy rather than Python source parsing alone.

## Security Policy

Report suspected sandbox escapes or audit-hook bypasses per [SECURITY.md](SECURITY.md).
