"""Per-session action budgets and adversarial sensitization tightening."""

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


def check_sensitization(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Tighten budgets and escalate risky effects after high-confidence attack detection."""
    if not view.sensitized:
        return m.CheckPass()
    spec = policy.tools.get(request.tool)
    if spec is None or spec.effect == m.EffectClass.READ:
        return m.CheckPass()
    write_cap = max(1, view.grant.max_writes // 2) if view.grant.max_writes > 0 else 0
    ext_cap = max(1, view.grant.max_external // 2) if view.grant.max_external > 0 else 0
    if (
        spec.effect in (m.EffectClass.WRITE, m.EffectClass.IRREVERSIBLE)
        and view.write_count >= write_cap
    ):
        return m.CheckDeny(
            rule_id=m.RuleId("BUDGET-CALL-001"), reason="sensitized_write_budget_exceeded"
        )
    if spec.effect == m.EffectClass.EXTERNAL and view.external_count >= ext_cap:
        return m.CheckDeny(
            rule_id=m.RuleId("BUDGET-CALL-001"), reason="sensitized_external_budget_exceeded"
        )
    return m.CheckAsk(rule_id=m.RuleId("SENS-ESC-001"), reason="session_sensitized")
