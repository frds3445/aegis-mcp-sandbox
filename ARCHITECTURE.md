# Architecture: aegis-mcp-sandbox

Untrusted code or tool inputs pass through three sequential fail-closed stages before reaching kernel system calls.

```
[JSON-RPC Tool Request]
          |
          v
  +-----------------------+
  | AST Static Verifier   |  ast_verifier.py: parses AST with zero execution,
  |                       |  blocks restricted imports, dunders, and builtins
  +-----------------------+
          | pass
          v
  +-----------------------+
  | Bubblewrap Command    |  bwrap.py: unshares user/pid/ipc/uts/net namespaces,
  | Builder               |  scrubs LD_*/PYTHON* vars, guards entrypoint flags
  +-----------------------+
          | spawn child
          v
  +-----------------------+
  | CPython PEP-578 Lock  |  audit_hook.py: verifies canonical realpath prefix,
  |                       |  denies write masks, dual-path mutations, and exec
  +-----------------------+
```

## Design Invariants

Canonical path checks resolve symlinks via `os.path.realpath` before comparing against resolved `allowed_read_roots`, preventing directory traversal or symlink hops inside permitted mount trees. Environment scrubbing drops dynamic linker and interpreter startup variables before building `--setenv` arguments so child Python interpreters cannot load preloaded shared objects.

All security decisions return explicit exceptions (`SecurityViolationError`, `SandboxConfigError`, or `ValueError`) rather than degrading permissively when configuration fields are malformed.
