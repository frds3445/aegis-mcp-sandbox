"""Unprivileged Linux user-namespace launcher built on Bubblewrap (bwrap).

Isolates untrusted AI agent or plugin code inside user, PID, mount, IPC, and
UTS namespaces. Ephemeral tmpfs mounts replace host shells and user home paths,
leaving only read-only Python runtime libraries and explicit state directories.
"""

from dataclasses import dataclass, field
import os
from pathlib import Path
from typing import List, Tuple

DEFAULT_BWRAP_BINARY = "/usr/bin/bwrap"
DEFAULT_SYSTEM_RO_MOUNTS: Tuple[str, ...] = (
    "/usr/lib",
    "/lib",
    "/lib64",
    "/etc/ssl",
    "/etc/ca-certificates",
)


@dataclass(frozen=True)
class SandboxPolicy:
    """Declarative filesystem, namespace, and network isolation policy."""

    workspace_dir: Path
    writable_state_dir: Path
    entrypoint: str
    python_binary: str = "/usr/bin/python3"
    bwrap_binary: str = DEFAULT_BWRAP_BINARY
    allow_network: bool = False
    extra_env: Tuple[Tuple[str, str], ...] = field(default_factory=tuple)


def is_bwrap_available(bwrap_binary: str = DEFAULT_BWRAP_BINARY) -> bool:
    """Return True when the Bubblewrap executable exists and is runnable."""
    return os.path.isfile(bwrap_binary) and os.access(bwrap_binary, os.X_OK)


def _append_namespace_flags(cmd: List[str], policy: SandboxPolicy) -> None:
    """Unshare kernel namespaces so child processes cannot inspect host state."""
    cmd.extend(
        [
            policy.bwrap_binary,
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--new-session",
            "--die-with-parent",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
        ]
    )
    if not policy.allow_network:
        # Dropping network namespace prevents lateral SSRF and external exfiltration.
        cmd.append("--unshare-net")


def _append_ro_bind_if_exists(cmd: List[str], host_path: str) -> None:
    """Bind host_path read-only after resolving symlinks if present on host."""
    resolved = os.path.realpath(host_path)
    if os.path.exists(resolved):
        cmd.extend(["--ro-bind", resolved, host_path])


def _append_system_mounts(cmd: List[str], policy: SandboxPolicy) -> None:
    """Bind host shared libraries read-only and mask shell binaries with tmpfs."""
    for sys_path in DEFAULT_SYSTEM_RO_MOUNTS:
        _append_ro_bind_if_exists(cmd, sys_path)

    if policy.allow_network:
        _append_ro_bind_if_exists(cmd, "/etc/resolv.conf")

    cmd.extend(
        [
            "--tmpfs",
            "/bin",
            "--tmpfs",
            "/usr/bin",
            "--ro-bind",
            policy.python_binary,
            policy.python_binary,
        ]
    )


def _append_workspace_mounts(cmd: List[str], policy: SandboxPolicy) -> None:
    """Expose workspace read-only while confining mutations to writable_state_dir."""
    home_dir = str(Path.home())
    workspace = os.path.abspath(os.fspath(policy.workspace_dir))
    state_dir = os.path.abspath(os.fspath(policy.writable_state_dir))
    cmd.extend(
        [
            "--tmpfs",
            home_dir,
            "--ro-bind",
            workspace,
            "/sandbox/workspace",
            "--bind",
            state_dir,
            state_dir,
            "--chdir",
            "/sandbox/workspace",
        ]
    )


def _append_clean_env(cmd: List[str], policy: SandboxPolicy) -> None:
    """Wipe host environment secrets via --clearenv before injecting allowlisted vars."""
    cmd.extend(
        [
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--setenv",
            "HOME",
            str(Path.home()),
            "--setenv",
            "PYTHONUNBUFFERED",
            "1",
            "--setenv",
            "PYTHONDONTWRITEBYTECODE",
            "1",
        ]
    )
    for key, value in policy.extra_env:
        cmd.extend(["--setenv", key, value])


def build_bwrap_args(policy: SandboxPolicy) -> List[str]:
    """Assemble the complete Bubblewrap CLI argument vector for safe subprocess launch."""
    cmd: List[str] = []
    _append_namespace_flags(cmd, policy)
    _append_system_mounts(cmd, policy)
    _append_workspace_mounts(cmd, policy)
    _append_clean_env(cmd, policy)
    cmd.extend([policy.python_binary, policy.entrypoint])
    return cmd
