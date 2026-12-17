"""Irreversible CPython PEP 578 runtime audit hook and kernel resource lock.

Pairs OS-level Bubblewrap isolation with interpreter-level syscall and module
enforcement. Once registered via sys.addaudithook, CPython offers no API to
remove the hook, stopping in-process RCE, dlopen, and arbitrary writes.
"""

from dataclasses import dataclass, field
import os
from pathlib import Path
import resource
import sys
from typing import Any, FrozenSet, Tuple

FORBIDDEN_PROCESS_EVENTS: FrozenSet[str] = frozenset(
    {
        "os.system",
        "os.exec",
        "os.spawn",
        "os.posix_spawn",
        "os.fork",
        "os.forkpty",
        "subprocess.Popen",
        "pty.spawn",
        "ctypes.dlopen",
    }
)

FILESYSTEM_MUTATION_EVENTS: FrozenSet[str] = frozenset(
    {
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.replace",
        "os.chmod",
        "os.chown",
        "os.symlink",
        "os.link",
        "shutil.rmtree",
    }
)

_WRITE_OPEN_CHARS: FrozenSet[str] = frozenset({"w", "a", "x", "+"})
_WRITE_OS_FLAGS: int = (
    os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
)
_LOCK_INSTALLED = False


@dataclass(frozen=True)
class RuntimeLockConfig:
    """In-process runtime confinement boundaries enforced by PEP 578."""

    writable_dir: Path
    allowed_socket_targets: FrozenSet[Tuple[str, int]] = field(
        default_factory=frozenset
    )
    disable_core_dumps: bool = True


@dataclass(frozen=True)
class AuditEventContext:
    """Normalized payload passed to PEP 578 event policy evaluators."""

    event: str
    args: Tuple[Any, ...]
    allowed_prefix: str
    allowed_targets: FrozenSet[Tuple[str, int]]


def _is_path_within_writable(target_path: Any, allowed_prefix: str) -> bool:
    """Resolve symlinks with realpath so links inside writable_dir cannot escape confinement."""
    if not isinstance(target_path, (str, os.PathLike)):
        return False
    canonical_prefix = os.path.realpath(allowed_prefix)
    resolved = os.path.realpath(os.fspath(target_path))
    if resolved == canonical_prefix:
        return True
    prefix_slash = canonical_prefix.rstrip(os.sep) + os.sep
    return resolved.startswith(prefix_slash)


def _is_write_open_request(args: Tuple[Any, ...]) -> bool:
    """Detect write intent across high-level mode strings and low-level os.open bitmasks."""
    if len(args) < 2:
        return False
    mode_arg = args[1]
    if isinstance(mode_arg, str) and not set(mode_arg).isdisjoint(_WRITE_OPEN_CHARS):
        return True
    return (
        len(args) >= 3
        and isinstance(args[2], int)
        and bool(args[2] & _WRITE_OS_FLAGS)
    )


def _check_open_event(args: Tuple[Any, ...], allowed_prefix: str) -> None:
    """Block file writes outside writable_dir, including os.open bitmasks and raw fds."""
    if not _is_write_open_request(args):
        return
    if not _is_path_within_writable(args[0], allowed_prefix):
        raise PermissionError(f"PEP-578 write policy denied path: {args[0]}")


def _check_socket_event(
    args: Tuple[Any, ...],
    allowed_targets: FrozenSet[Tuple[str, int]],
) -> None:
    """Block outbound TCP/UDP connects not explicitly declared in allowed_targets."""
    if len(args) < 2:
        return
    address = args[1]
    if not isinstance(address, tuple) or len(address) < 2:
        return
    target = (str(address[0]), int(address[1]))
    if target not in allowed_targets:
        raise PermissionError(
            f"PEP-578 egress policy denied target {target[0]}:{target[1]}"
        )


def _check_mutation_event(args: Tuple[Any, ...], allowed_prefix: str) -> None:
    """Check source and destination paths on unlink, rename, symlink, link, and chmod calls."""
    if not args:
        return
    for operand in args[:2]:
        if isinstance(operand, (str, os.PathLike)) and not _is_path_within_writable(
            operand, allowed_prefix
        ):
            raise PermissionError(f"PEP-578 mutation policy denied target: {operand}")


class AuditPolicyEvaluator:
    """Stateful PEP 578 callback enforcing process, file, and socket boundaries."""

    def __init__(self, config: RuntimeLockConfig) -> None:
        self._allowed_prefix = os.path.realpath(os.fspath(config.writable_dir))
        self._allowed_targets = config.allowed_socket_targets

    def __call__(self, event: str, args: Tuple[Any, ...]) -> None:
        evaluate_audit_event(
            AuditEventContext(
                event=event,
                args=args,
                allowed_prefix=self._allowed_prefix,
                allowed_targets=self._allowed_targets,
            )
        )


def evaluate_audit_event(ctx: AuditEventContext) -> None:
    """Evaluate a single CPython PEP 578 audit event against confinement rules."""
    if ctx.event in FORBIDDEN_PROCESS_EVENTS:
        raise PermissionError(
            f"PEP-578 execution policy permanently blocked event: {ctx.event}"
        )
    if ctx.event == "open":
        _check_open_event(ctx.args, ctx.allowed_prefix)
    elif ctx.event == "socket.connect":
        _check_socket_event(ctx.args, ctx.allowed_targets)
    elif ctx.event in FILESYSTEM_MUTATION_EVENTS:
        _check_mutation_event(ctx.args, ctx.allowed_prefix)


def _apply_kernel_rlimits() -> None:
    """Disable core dumps at the POSIX kernel level to prevent memory leaks."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass


def install_audit_lock(config: RuntimeLockConfig) -> None:
    """Register permanent PEP 578 CPython audit hook enforcing confinement."""
    global _LOCK_INSTALLED
    if _LOCK_INSTALLED:
        return
    sys.dont_write_bytecode = True
    if config.disable_core_dumps:
        _apply_kernel_rlimits()
    sys.addaudithook(AuditPolicyEvaluator(config))
    _LOCK_INSTALLED = True
