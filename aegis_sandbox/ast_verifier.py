"""Static AST verifier guarding against OWASP ASI05 unexpected code execution.

Parses untrusted Python modules strictly in memory without compiling or
executing code, rejecting dynamic eval/exec primitives, banned system imports,
and excessive control-flow nesting depth prior to sandbox execution.
"""

import ast
from dataclasses import dataclass
from typing import FrozenSet, List, Tuple

BANNED_IMPORTS: FrozenSet[str] = frozenset(
    {
        "subprocess",
        "pty",
        "ctypes",
        "cffi",
        "pickle",
        "marshal",
        "socket",
        "http",
        "urllib",
        "importlib",
        "os",
        "sys",
        "builtins",
        "shutil",
        "inspect",
    }
)

BANNED_CALL_NAMES: FrozenSet[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "breakpoint",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "open",
    }
)

BANNED_DUNDER_ATTRS: FrozenSet[str] = frozenset(
    {
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__code__",
        "__closure__",
    }
)

BRANCH_NODE_TYPES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With)


@dataclass(frozen=True)
class AstSafetyResult:
    """Outcome of static AST inspection on candidate agent code."""

    passed: bool
    max_nesting_depth: int
    violations: Tuple[str, ...]


def _measure_nesting_depth(node: ast.AST, current_depth: int = 0) -> int:
    """Recursively compute maximum control-flow nesting depth across AST branches."""
    next_depth = current_depth + 1 if isinstance(node, BRANCH_NODE_TYPES) else current_depth
    deepest = next_depth
    for child in ast.iter_child_nodes(node):
        child_depth = _measure_nesting_depth(child, next_depth)
        if child_depth > deepest:
            deepest = child_depth
    return deepest


def _check_banned_module(
    module_name: str,
    lineno: int,
    violations: List[str],
) -> None:
    """Record a violation when module root belongs to BANNED_IMPORTS."""
    root_mod = module_name.split(".")[0]
    if root_mod in BANNED_IMPORTS:
        violations.append(f"Line {lineno}: banned import '{root_mod}'")


def _inspect_import_node(node: ast.AST, violations: List[str]) -> None:
    """Flag banned standard library or FFI modules in import statements."""
    if isinstance(node, ast.Import):
        for alias in node.names:
            _check_banned_module(alias.name, node.lineno, violations)
        return
    if isinstance(node, ast.ImportFrom) and node.module:
        _check_banned_module(node.module, node.lineno, violations)


def _inspect_call_or_attr_node(node: ast.AST, violations: List[str]) -> None:
    """Flag dynamic code evaluation builtins and introspection gadget attributes."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id in BANNED_CALL_NAMES:
            violations.append(f"Line {node.lineno}: banned call '{node.func.id}'")
    if isinstance(node, ast.Attribute) and node.attr in BANNED_DUNDER_ATTRS:
        violations.append(f"Line {node.lineno}: banned introspection attr '{node.attr}'")


def verify_python_source(
    source_code: str,
    max_depth: int = 3,
) -> AstSafetyResult:
    """Verify untrusted Python code via pure AST traversal before execution."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return AstSafetyResult(
            passed=False,
            max_nesting_depth=0,
            violations=(f"SyntaxError line {exc.lineno}: {exc.msg}",),
        )

    violations: List[str] = []
    for node in ast.walk(tree):
        _inspect_import_node(node, violations)
        _inspect_call_or_attr_node(node, violations)

    depth = _measure_nesting_depth(tree)
    if depth > max_depth:
        violations.append(
            f"Control-flow nesting depth {depth} exceeds limit {max_depth}"
        )

    return AstSafetyResult(
        passed=len(violations) == 0,
        max_nesting_depth=depth,
        violations=tuple(violations),
    )
