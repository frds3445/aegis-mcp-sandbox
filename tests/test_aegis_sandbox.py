"""Unit tests for Bubblewrap CLI assembly, PEP 578 policy logic, AST safety, and MCP gateway."""

import os
from pathlib import Path
import tempfile
import unittest

from aegis_sandbox.ast_verifier import verify_python_source
from aegis_sandbox.audit_hook import AuditEventContext, evaluate_audit_event
from aegis_sandbox.bwrap import SandboxPolicy, build_bwrap_args
from aegis_sandbox.mcp_gateway import McpAuditGateway, ToolPolicy


class AegisSandboxTests(unittest.TestCase):
    """Deterministic unit verification covering all four defense layers."""

    def test_bwrap_command_enforces_namespaces_and_clearenv(self) -> None:
        policy = SandboxPolicy(
            workspace_dir=Path("/tmp/work"),
            writable_state_dir=Path("/tmp/state"),
            entrypoint="runner.py",
            allow_network=False,
        )
        args = build_bwrap_args(policy)
        for required_flag in (
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--clearenv",
            "/bin",
            "/usr/bin",
        ):
            self.assertIn(required_flag, args)
        self.assertEqual(args[-2:], ["/usr/bin/python3", "runner.py"])

    def test_pep578_evaluator_blocks_rce_writes_and_egress(self) -> None:
        ctx_proc = AuditEventContext(
            event="subprocess.Popen",
            args=(["/bin/sh"],),
            allowed_prefix="/tmp/state",
            allowed_targets=frozenset({("127.0.0.1", 8080)}),
        )
        with self.assertRaises(PermissionError):
            evaluate_audit_event(ctx_proc)

        ctx_write_escape = AuditEventContext(
            event="open",
            args=("/tmp/state_evil/key", "w"),
            allowed_prefix="/tmp/state",
            allowed_targets=frozenset(),
        )
        with self.assertRaises(PermissionError):
            evaluate_audit_event(ctx_write_escape)

        ctx_egress_ok = AuditEventContext(
            event="socket.connect",
            args=(None, ("127.0.0.1", 8080)),
            allowed_prefix="/tmp/state",
            allowed_targets=frozenset({("127.0.0.1", 8080)}),
        )
        evaluate_audit_event(ctx_egress_ok)

        ctx_egress_blocked = AuditEventContext(
            event="socket.connect",
            args=(None, ("169.254.169.254", 80)),
            allowed_prefix="/tmp/state",
            allowed_targets=frozenset({("127.0.0.1", 8080)}),
        )
        with self.assertRaises(PermissionError):
            evaluate_audit_event(ctx_egress_blocked)

    def test_bwrap_rejects_dangerous_env_overrides_and_flag_injection(self) -> None:
        bad_env = SandboxPolicy(
            workspace_dir=Path("/tmp/work"),
            writable_state_dir=Path("/tmp/state"),
            entrypoint="runner.py",
            extra_env=(("LD_PRELOAD", "/tmp/evil.so"),),
        )
        with self.assertRaises(ValueError):
            build_bwrap_args(bad_env)

        bad_entry = SandboxPolicy(
            workspace_dir=Path("/tmp/work"),
            writable_state_dir=Path("/tmp/state"),
            entrypoint="-c",
        )
        with self.assertRaises(ValueError):
            build_bwrap_args(bad_entry)

    def test_pep578_blocks_symlink_escape_os_open_bitmask_and_rename_dest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_root:
            root = Path(tmp_root)
            allowed = root / "state"
            outside = root / "outside"
            allowed.mkdir()
            outside.mkdir()
            link_path = allowed / "escape_link"
            link_path.symlink_to(outside / "pwned.txt")

            ctx_symlink = AuditEventContext(
                event="open",
                args=(str(link_path), "w", 0),
                allowed_prefix=str(allowed),
                allowed_targets=frozenset(),
            )
            with self.assertRaises(PermissionError):
                evaluate_audit_event(ctx_symlink)

            ctx_os_open = AuditEventContext(
                event="open",
                args=(str(outside / "raw.txt"), None, os.O_WRONLY | os.O_CREAT),
                allowed_prefix=str(allowed),
                allowed_targets=frozenset(),
            )
            with self.assertRaises(PermissionError):
                evaluate_audit_event(ctx_os_open)

            ctx_rename_dest = AuditEventContext(
                event="os.rename",
                args=(str(allowed / "src.txt"), str(outside / "dst.txt")),
                allowed_prefix=str(allowed),
                allowed_targets=frozenset(),
            )
            with self.assertRaises(PermissionError):
                evaluate_audit_event(ctx_rename_dest)

    def test_ast_verifier_rejects_banned_calls_and_deep_nesting(self) -> None:
        safe = verify_python_source("def add(a: int, b: int) -> int:\n    return a + b\n")
        self.assertTrue(safe.passed)

        unsafe_eval = verify_python_source("result = eval('1 + 1')\n")
        self.assertFalse(unsafe_eval.passed)

        unsafe_getattr = verify_python_source("import builtins\nx = getattr(builtins, 'eval')\n")
        self.assertFalse(unsafe_getattr.passed)

        deep_code = (
            "def f(x: int) -> int:\n"
            "    if x > 0:\n"
            "        for i in range(x):\n"
            "            if i > 1:\n"
            "                while i > 0:\n"
            "                    return i\n"
            "    return 0\n"
        )
        unsafe_depth = verify_python_source(deep_code, max_depth=3)
        self.assertFalse(unsafe_depth.passed)

    def test_mcp_gateway_enforces_policies_redaction_and_hmac_chain(self) -> None:
        gateway = McpAuditGateway(
            policies=[
                ToolPolicy(name="read_doc", allowed_args=frozenset({"path", "note"})),
                ToolPolicy(
                    name="deploy_release",
                    allowed_args=frozenset({"tag"}),
                    requires_hitl=True,
                ),
            ],
            audit_secret=b"aegis-test-hmac-secret-key-2026",
        )

        allowed_res = gateway.inspect_jsonrpc_call(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {
                    "name": "read_doc",
                    "arguments": {
                        "path": "docs/spec.md",
                        "note": "Authorization: Bearer super_secret_token_value_123",
                    },
                },
            }
        )
        self.assertTrue(allowed_res.allowed)
        self.assertIn("[REDACTED_SECRET]", allowed_res.sanitized_arguments["note"])

        hitl_res = gateway.inspect_jsonrpc_call(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "deploy_release", "arguments": {"tag": "v1.2.0"}},
            }
        )
        self.assertFalse(hitl_res.allowed)
        self.assertTrue(hitl_res.requires_hitl)

        denied_res = gateway.inspect_jsonrpc_call(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "shell_exec", "arguments": {"cmd": "id"}},
            }
        )
        self.assertFalse(denied_res.allowed)
        self.assertTrue(gateway.verify_audit_chain())
        self.assertEqual(len(gateway.audit_log), 3)


if __name__ == "__main__":
    unittest.main()
