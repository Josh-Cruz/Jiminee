"""Per-session action, write, and external egress budget enforcement."""

from __future__ import annotations

from jiminee.core import models as m


def check_budget(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Deny calls once total calls, writes, or external sends exhaust the grant budget."""
    spec = policy.tools.get(request.tool)
    if spec is None:
        return m.CheckDeny(rule_id=m.RuleId("CAP-TOOL-001"), reason="unknown_tool")
    if view.call_count >= view.grant.max_calls:
        return m.CheckDeny(rule_id=m.RuleId("BUDGET-CALL-001"), reason="max_calls_exceeded")
    if (
        spec.effect in (m.EffectClass.WRITE, m.EffectClass.IRREVERSIBLE)
        and view.write_count >= view.grant.max_writes
    ):
        return m.CheckDeny(rule_id=m.RuleId("BUDGET-CALL-001"), reason="max_writes_exceeded")
    if spec.effect == m.EffectClass.EXTERNAL and view.external_count >= view.grant.max_external:
        return m.CheckDeny(rule_id=m.RuleId("BUDGET-CALL-001"), reason="max_external_exceeded")
    return m.CheckPass()
