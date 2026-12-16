"""Model Context Protocol (MCP) JSON-RPC 2.0 tool-call governance gateway.

Mitigates OWASP Agentic Top 10 risks (ASI02 Tool Misuse, ASI03 Privilege Abuse)
by enforcing strict tool allowlists, payload ceilings, sensitive token redaction,
and tamper-evident HMAC-SHA256 hash-chained audit logs in RAM.
"""

from dataclasses import dataclass, field
import hashlib
import hmac
import json
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

SECRET_REDACTION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:sk|gho|ghp|xoxb)-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\b0x[0-9a-fA-F]{64}\b"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{16,}"),
)

ZERO_HASH_CHAIN_ANCHOR = "0" * 64


@dataclass(frozen=True)
class ToolPolicy:
    """Least-privilege capability contract for a single MCP tool."""

    name: str
    allowed_args: FrozenSet[str] = field(default_factory=frozenset)
    requires_hitl: bool = False
    max_payload_bytes: int = 8192


@dataclass(frozen=True)
class AuditLogEntry:
    """Immutable hash-chained audit record produced for each tool evaluation."""

    sequence: int
    tool_name: str
    decision: str
    reason: str
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class GatewayDecision:
    """Result returned by McpAuditGateway after inspecting a JSON-RPC request."""

    allowed: bool
    requires_hitl: bool
    reason: str
    sanitized_arguments: Dict[str, Any]
    audit_entry: AuditLogEntry


def redact_sensitive_strings(value: Any) -> Any:
    """Recursively mask API tokens and 256-bit hex secrets before logging or routing."""
    if isinstance(value, str):
        masked = value
        for pattern in SECRET_REDACTION_PATTERNS:
            masked = pattern.sub("[REDACTED_SECRET]", masked)
        return masked
    if isinstance(value, dict):
        return {k: redact_sensitive_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_sensitive_strings(item) for item in value]
    return value


def _compute_entry_hmac(
    hmac_key: bytes,
    payload: Dict[str, Any],
) -> str:
    """Bind audit sequence, decision, and previous hash via HMAC-SHA256."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()


class McpAuditGateway:
    """In-memory policy enforcement and hash-chain auditor for MCP tools/call requests."""

    def __init__(self, policies: List[ToolPolicy], audit_secret: bytes) -> None:
        if len(audit_secret) < 16:
            raise ValueError("audit_secret must contain at least 16 bytes of entropy")
        self._policies: Dict[str, ToolPolicy] = {p.name: p for p in policies}
        self._secret = audit_secret
        self._chain: List[AuditLogEntry] = []

    def _record_decision(
        self,
        spec: Dict[str, Any],
    ) -> AuditLogEntry:
        """Append an HMAC-chained audit entry linking back to the prior record."""
        prev_hash = self._chain[-1].entry_hash if self._chain else ZERO_HASH_CHAIN_ANCHOR
        seq = len(self._chain) + 1
        digest_payload = {
            "sequence": seq,
            "tool_name": spec["tool_name"],
            "decision": spec["decision"],
            "reason": spec["reason"],
            "prev_hash": prev_hash,
        }
        entry = AuditLogEntry(
            sequence=seq,
            tool_name=spec["tool_name"],
            decision=spec["decision"],
            reason=spec["reason"],
            prev_hash=prev_hash,
            entry_hash=_compute_entry_hmac(self._secret, digest_payload),
        )
        self._chain.append(entry)
        return entry

    def _validate_tool_request(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> Optional[str]:
        """Return rejection reason if request violates allowlist, schema, or size caps."""
        policy = self._policies.get(tool_name)
        if policy is None:
            return f"Tool '{tool_name}' is not present in allowlist"
        raw_bytes = len(json.dumps(arguments, separators=(",", ":")).encode("utf-8"))
        if raw_bytes > policy.max_payload_bytes:
            return f"Payload size {raw_bytes} exceeds cap {policy.max_payload_bytes}"
        unknown_keys = sorted(set(arguments.keys()) - set(policy.allowed_args))
        if unknown_keys:
            return f"Disallowed argument keys: {', '.join(unknown_keys)}"
        return None

    def inspect_jsonrpc_call(self, request: Dict[str, Any]) -> GatewayDecision:
        """Inspect an MCP tools/call JSON-RPC payload and return a signed decision."""
        if request.get("jsonrpc") != "2.0" or request.get("method") != "tools/call":
            entry = self._record_decision(
                {"tool_name": "<invalid>", "decision": "DENY", "reason": "Unsupported JSON-RPC method"}
            )
            return GatewayDecision(False, False, entry.reason, {}, entry)

        params = request.get("params") or {}
        tool_name = str(params.get("name") or "")
        arguments = dict(params.get("arguments") or {})
        rejection = self._validate_tool_request(tool_name, arguments)
        if rejection:
            entry = self._record_decision(
                {"tool_name": tool_name, "decision": "DENY", "reason": rejection}
            )
            return GatewayDecision(False, False, rejection, {}, entry)

        policy = self._policies[tool_name]
        sanitized = redact_sensitive_strings(arguments)
        decision_label = "HITL_REQUIRED" if policy.requires_hitl else "ALLOW"
        reason = "Human approval gate required" if policy.requires_hitl else "Policy checks passed"
        entry = self._record_decision(
            {"tool_name": tool_name, "decision": decision_label, "reason": reason}
        )
        return GatewayDecision(
            allowed=not policy.requires_hitl,
            requires_hitl=policy.requires_hitl,
            reason=reason,
            sanitized_arguments=sanitized,
            audit_entry=entry,
        )

    def verify_audit_chain(self) -> bool:
        """Recompute every HMAC link from the genesis anchor to detect log tampering."""
        expected_prev = ZERO_HASH_CHAIN_ANCHOR
        for entry in self._chain:
            if entry.prev_hash != expected_prev:
                return False
            expected_hmac = _compute_entry_hmac(
                self._secret,
                {
                    "sequence": entry.sequence,
                    "tool_name": entry.tool_name,
                    "decision": entry.decision,
                    "reason": entry.reason,
                    "prev_hash": entry.prev_hash,
                },
            )
            if not hmac.compare_digest(entry.entry_hash, expected_hmac):
                return False
            expected_prev = entry.entry_hash
        return True

    @property
    def audit_log(self) -> Tuple[AuditLogEntry, ...]:
        """Return immutable snapshot of recorded audit entries."""
        return tuple(self._chain)
