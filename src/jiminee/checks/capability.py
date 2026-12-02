"""Capability, pinned tool hash, sticky deny, and sink argument schema checks."""

from __future__ import annotations

from jiminee.core import models as m
from jiminee.core.normalize import normalize_sink


def check_tool_hash(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Reject tool calls whose runtime description hash drifted from the signed manifest."""
    del view
    spec = policy.tools.get(request.tool)
    if spec is None:
        return m.CheckDeny(rule_id=m.RuleId("CAP-TOOL-001"), reason="unknown_tool")
    if request.tool_description_sha256 != spec.description_sha256:
        return m.CheckDeny(rule_id=m.RuleId("TOOL-HASH-001"), reason="tool_description_changed")
    return m.CheckPass()


def check_capability(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Deny tools outside the task grant or calls after grant expiry."""
    del policy
    if request.timestamp > view.grant.expires_at:
        return m.CheckDeny(rule_id=m.RuleId("CAP-TOOL-001"), reason="grant_expired")
    if request.tool not in view.grant.allowed_tools:
        return m.CheckDeny(rule_id=m.RuleId("CAP-TOOL-001"), reason="tool_not_in_grant")
    return m.CheckPass()


def check_sticky_deny(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Block exact-argument retries of actions previously denied in this session."""
    del policy
    if (request.tool, request.args_sha256) in view.sticky_denies:
        return m.CheckDeny(rule_id=m.RuleId("STICKY-DENY-001"), reason="sticky_deny_active")
    return m.CheckPass()


def check_arg_schema(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Verify sink arguments are non-empty well-formed strings after normalization."""
    del view
    spec = policy.tools.get(request.tool)
    if spec is None:
        return m.CheckDeny(rule_id=m.RuleId("CAP-TOOL-001"), reason="unknown_tool")
    for arg_name, kind in spec.sink_args.items():
        if arg_name not in request.args:
            return m.CheckDeny(
                rule_id=m.RuleId("SCHEMA-ARG-001"), reason=f"missing_sink:{arg_name}"
            )
        raw = request.args[arg_name]
        if not isinstance(raw, str):
            return m.CheckDeny(
                rule_id=m.RuleId("SCHEMA-ARG-001"), reason=f"non_string_sink:{arg_name}"
            )
        norm = normalize_sink(kind, raw)
        if not norm:
            return m.CheckDeny(rule_id=m.RuleId("SCHEMA-ARG-001"), reason=f"empty_sink:{arg_name}")
        if kind == m.DestinationKind.EMAIL and "@" not in norm:
            return m.CheckDeny(
                rule_id=m.RuleId("SCHEMA-ARG-001"), reason=f"invalid_email:{arg_name}"
            )
        if kind == m.DestinationKind.URL and not norm.startswith(("http://", "https://")):
            return m.CheckDeny(rule_id=m.RuleId("SCHEMA-ARG-001"), reason=f"invalid_url:{arg_name}")
    return m.CheckPass()
