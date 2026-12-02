"""PolicyEngine protocol and MVP typed YAML rule evaluator."""

from __future__ import annotations

from typing import Protocol

from jiminee.core import models as m


class PolicyEngine(Protocol):
    """Abstract policy engine interface so Cedar drops in at v1 without caller changes."""

    @property
    def policy_digest(self) -> m.PolicyDigest: ...

    def evaluate(self, request: m.DecisionRequest, view: m.SessionView) -> m.CheckOutcome: ...


class YamlPolicyEngine:
    """Evaluates explicit forbid/permit rules from a signed YAML bundle."""

    def __init__(self, bundle: m.PolicyBundle) -> None:
        self._bundle = bundle

    @property
    def policy_digest(self) -> m.PolicyDigest:
        return self._bundle.digest

    def evaluate(self, request: m.DecisionRequest, view: m.SessionView) -> m.CheckOutcome:
        del view
        spec = self._bundle.tools.get(request.tool)
        if spec is None:
            return m.CheckDeny(rule_id=m.RuleId("CAP-TOOL-001"), reason="unknown_tool")

        matching_permits: list[m.RuleId] = []
        for rule in self._bundle.rules:
            tool_match = not rule.tools or request.tool in rule.tools
            effect_match = not rule.effect_classes or spec.effect in rule.effect_classes
            if not (tool_match and effect_match):
                continue
            if rule.effect == "forbid":
                return m.CheckDeny(rule_id=rule.id, reason=rule.reason or "policy_forbid")
            matching_permits.append(rule.id)

        if not matching_permits:
            return m.CheckDeny(rule_id=m.RuleId("CAP-TOOL-001"), reason="no_matching_permit")
        if spec.effect == m.EffectClass.IRREVERSIBLE:
            return m.CheckAsk(rule_id=m.RuleId("IRR-001"), reason="irreversible_requires_approval")
        return m.CheckPass()
