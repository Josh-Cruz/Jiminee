"""Deterministic offline replay of hash-chained session audit logs."""

from __future__ import annotations

from pathlib import Path

from jiminee.audit.chain import load_events
from jiminee.core import models as m
from jiminee.core.cascade import decide
from jiminee.core.session import fold
from jiminee.policy.engine import PolicyEngine


class ReplayDiff(m.FrozenModel):
    call_id: str
    tool: m.ToolName
    original_verdict: m.Verdict
    replayed_verdict: m.Verdict


class ReplayReport(m.FrozenModel):
    total_decisions: int
    diffs: tuple[ReplayDiff, ...]
    original_counts: dict[str, int]
    replayed_counts: dict[str, int]


def replay_session(log_path: Path, policy: m.PolicyBundle, engine: PolicyEngine) -> ReplayReport:
    """Re-fold recorded events and re-run pure decide() with recorded judge outcomes."""
    events = load_events(log_path)
    prefix: list[m.SessionEvent] = []
    proposed: dict[str, m.ToolProposed] = {}
    diffs: list[ReplayDiff] = []
    orig_counts = {"ALLOW": 0, "ASK": 0, "DENY": 0}
    new_counts = {"ALLOW": 0, "ASK": 0, "DENY": 0}
    total = 0

    for event in events:
        if isinstance(event, m.ToolProposed):
            proposed[event.call_id] = event
            prefix.append(event)
            continue
        if isinstance(event, m.Decided):
            total += 1
            orig_v = event.decision.verdict
            orig_counts[orig_v.name] += 1
            prop = proposed[event.call_id]
            view = fold(prefix)
            spec = policy.tools.get(prop.tool)
            req = m.DecisionRequest(
                session_id=view.session_id,
                tool=prop.tool,
                args=prop.args,
                args_sha256=prop.args_sha256,
                tool_description_sha256=spec.description_sha256 if spec else "0" * 64,
                stage=event.decision.stage,
                timestamp=prop.timestamp,
            )
            replayed = decide(
                req,
                view,
                policy,
                engine,
                judge_outcome=event.judge_outcome,
                prev_hash=event.decision.prev_hash,
                decision_id=event.decision.decision_id,
            )
            new_counts[replayed.verdict.name] += 1
            if replayed.verdict != orig_v:
                diff = ReplayDiff(
                    call_id=event.call_id,
                    tool=prop.tool,
                    original_verdict=orig_v,
                    replayed_verdict=replayed.verdict,
                )
                diffs.append(diff)
        prefix.append(event)

    return ReplayReport(
        total_decisions=total,
        diffs=tuple(diffs),
        original_counts=orig_counts,
        replayed_counts=new_counts,
    )
