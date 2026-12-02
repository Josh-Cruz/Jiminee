"""Event-sourced session state folding and monotonic grant narrowing."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from jiminee.core import models as m
from jiminee.core.normalize import clean_text


class SessionOrderError(ValueError):
    """Raised when session events violate TaskStarted-first ordering."""


class GrantWideningError(ValueError):
    """Raised when an automated grant update attempts to widen privileges."""


def narrow_grant(current: m.Grant, proposed: m.Grant) -> m.Grant:
    """Return proposed grant only if every capability and limit stays within current."""
    if not proposed.allowed_tools.issubset(current.allowed_tools):
        extra = sorted(proposed.allowed_tools - current.allowed_tools)
        raise GrantWideningError(f"Cannot widen tools: {extra}")
    for kind, dests in proposed.allowed_destinations.items():
        allowed = current.allowed_destinations.get(kind, frozenset())
        if not dests.issubset(allowed):
            raise GrantWideningError(f"Cannot widen {kind}: {sorted(dests - allowed)}")
    for field_name in ("max_calls", "max_writes", "max_external", "max_judge_calls"):
        if getattr(proposed, field_name) > getattr(current, field_name):
            raise GrantWideningError(f"Cannot widen {field_name}")
    if proposed.expires_at > current.expires_at:
        raise GrantWideningError("Cannot extend grant expiry without human widening")
    return proposed


def fold(events: Sequence[m.SessionEvent]) -> m.SessionView:
    """Fold an immutable SessionEvent log into the current SessionView."""
    if not events or not isinstance(events[0], m.TaskStarted):
        raise SessionOrderError("Session must begin with TaskStarted before any untrusted output")
    start = events[0]
    grant = start.grant
    untrusted_segments: list[str] = []
    untrusted_sources: list[tuple[str, str]] = []
    call_count = write_count = external_count = judge_calls = 0
    sticky_denies: set[tuple[m.ToolName, m.ArgsHash]] = set()
    active_approvals: dict[m.ArgsHash, datetime] = {}
    seen_conf: set[m.Confidentiality] = set()
    executed_tools: list[m.ToolName] = []
    proposed_args: dict[str, tuple[m.ToolName, m.ArgsHash]] = {}

    for event in events[1:]:
        if isinstance(event, m.TaskStarted):
            raise SessionOrderError("Duplicate TaskStarted event")
        if isinstance(event, m.GrantNarrowed):
            grant = narrow_grant(grant, event.new_grant)
        elif isinstance(event, m.GrantWidened):
            if not event.approver.strip():
                raise GrantWideningError("GrantWidened requires a non-empty human approver")
            grant = event.new_grant
        elif isinstance(event, m.ToolProposed):
            proposed_args[event.call_id] = (event.tool, event.args_sha256)
        elif isinstance(event, m.Decided):
            call_count += 1
            effect = event.decision.risk.effect
            write_count += int(effect in (m.EffectClass.WRITE, m.EffectClass.IRREVERSIBLE))
            external_count += int(effect == m.EffectClass.EXTERNAL)
            used_judge = any(ev.name == "judge" and ev.used for ev in event.decision.evaluators)
            judge_calls += int(used_judge)
            if event.decision.verdict == m.Verdict.DENY and event.call_id in proposed_args:
                sticky_denies.add(proposed_args[event.call_id])
        elif isinstance(event, m.ApprovalGranted):
            active_approvals[event.args_hash] = event.expires_at
        elif isinstance(event, m.ToolExecuted):
            active_approvals.pop(event.args_sha256, None)
            if event.succeeded:
                executed_tools.append(event.tool)
        else:
            seen_conf.add(event.label.confidentiality)
            if event.label.integrity == m.Integrity.UNTRUSTED:
                untrusted_segments.append(clean_text(event.content))
                untrusted_sources.append((event.tool, event.call_id))

    return m.SessionView(
        session_id=start.session_id,
        task_text=start.task_text,
        grant=grant,
        policy_digest=start.policy_digest,
        untrusted_segments=tuple(untrusted_segments),
        untrusted_sources=tuple(untrusted_sources),
        call_count=call_count,
        write_count=write_count,
        external_count=external_count,
        judge_calls=judge_calls,
        sticky_denies=frozenset(sticky_denies),
        active_approvals=active_approvals,
        seen_confidentiality=frozenset(seen_conf),
        executed_tools=tuple(executed_tools),
    )
