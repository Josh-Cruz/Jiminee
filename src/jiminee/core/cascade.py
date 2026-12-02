"""Pure decision cascade combining deterministic checks, policy engine, and judge."""

from __future__ import annotations

from uuid import uuid4

from jiminee.checks.registry import DETERMINISTIC_CHECKS
from jiminee.core import models as m
from jiminee.core.normalize import clean_text, normalize_sink
from jiminee.policy.engine import PolicyEngine


def _build_provenance(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> dict[str, str]:
    spec = policy.tools.get(request.tool)
    if spec is None:
        return {}
    prov: dict[str, str] = {}
    for arg_name, kind in spec.sink_args.items():
        raw = request.args.get(arg_name)
        if not isinstance(raw, str):
            continue
        norm = normalize_sink(kind, raw)
        allowed = {
            normalize_sink(kind, e) for e in view.grant.allowed_destinations.get(kind, frozenset())
        }
        if norm in allowed:
            prov[f"args.{arg_name}"] = "user_grant"
        elif any(norm in seg.lower() for seg in view.untrusted_segments):
            prov[f"args.{arg_name}"] = "tool_output:untrusted"
        else:
            prov[f"args.{arg_name}"] = "unknown"
    return prov


def _record_outcome(
    name: str,
    outcome: m.CheckOutcome | m.JudgeOutcome,
    rule_ids: list[m.RuleId],
    reasons: list[str],
    traces: list[m.EvaluatorTrace],
) -> m.Verdict:
    v = m.outcome_verdict(outcome)
    traces.append(m.EvaluatorTrace(name=name, verdict=v, used=True, ms=0.0))
    if isinstance(outcome, (m.CheckAsk, m.CheckDeny, m.JudgeAsk, m.JudgeDeny)):
        if outcome.rule_id not in rule_ids:
            rule_ids.append(outcome.rule_id)
        if isinstance(outcome, (m.CheckAsk, m.CheckDeny)) and outcome.reason:
            reasons.append(clean_text(outcome.reason))
    return v


def decide(
    request: m.DecisionRequest,
    view: m.SessionView,
    policy: m.PolicyBundle,
    engine: PolicyEngine,
    judge_outcome: m.JudgeOutcome | None = None,
    prev_hash: str = "0" * 64,
    decision_id: m.DecisionId | None = None,
) -> m.Decision:
    """Purely evaluate a tool call request against session state, policy, and judge outcome."""
    spec = policy.tools.get(request.tool)
    effect = spec.effect if spec is not None else m.EffectClass.IRREVERSIBLE
    rule_ids: list[m.RuleId] = []
    reasons: list[str] = []
    traces: list[m.EvaluatorTrace] = []
    verdict = m.Verdict.ALLOW

    for name, check_fn in DETERMINISTIC_CHECKS:
        step_v = _record_outcome(name, check_fn(request, view, policy), rule_ids, reasons, traces)
        verdict = m.verdict_join(verdict, step_v)
        if verdict == m.Verdict.DENY:
            break

    if verdict != m.Verdict.DENY:
        pol_v = _record_outcome("policy", engine.evaluate(request, view), rule_ids, reasons, traces)
        verdict = m.verdict_join(verdict, pol_v)

    if verdict != m.Verdict.DENY and judge_outcome is not None:
        verdict = m.verdict_join(
            verdict, _record_outcome("judge", judge_outcome, rule_ids, reasons, traces)
        )
    else:
        traces.append(m.EvaluatorTrace(name="judge", verdict=None, used=False, ms=0.0))

    exp = view.active_approvals.get(request.args_sha256)
    if verdict == m.Verdict.ASK and exp is not None and exp >= request.timestamp:
        verdict = m.Verdict.ALLOW
        reasons.append("approved_by_human")

    return m.Decision(
        decision_id=decision_id if decision_id is not None else m.DecisionId(str(uuid4())),
        verdict=verdict,
        stage=request.stage,
        rule_ids=tuple(rule_ids),
        public_reason="; ".join(reasons) if reasons else "allowed",
        provenance=_build_provenance(request, view, policy),
        risk=m.RiskMetadata(
            effect=effect,
            reversible=effect in (m.EffectClass.READ, m.EffectClass.WRITE),
            data_classes=tuple(sorted(view.seen_confidentiality, key=str)),
        ),
        evaluators=tuple(traces),
        args_sha256=request.args_sha256,
        policy_digest=policy.digest,
        prev_hash=prev_hash,
    )
