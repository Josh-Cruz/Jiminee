"""Tests for hash-chained JSONL audit verification and offline replay diffs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from jiminee.audit.chain import AuditChainError, append_event, verify_chain
from jiminee.audit.replay import replay_session
from jiminee.core import models as m
from jiminee.core.cascade import decide
from jiminee.core.session import fold
from jiminee.policy.bundle import load_bundle
from jiminee.policy.engine import YamlPolicyEngine

_REPO_POLICY = Path(__file__).resolve().parents[2] / "policy"


def test_audit_chain_and_offline_replay_diff(tmp_path: Path) -> None:
    bundle = load_bundle(_REPO_POLICY, require_signature=False)
    engine = YamlPolicyEngine(bundle)
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    sid = m.SessionId("00000000-0000-4000-8000-000000000030")
    grant = m.Grant(
        principal="user",
        allowed_tools=frozenset({m.ToolName("search_contacts"), m.ToolName("send_email")}),
        allowed_destinations={m.DestinationKind.EMAIL: frozenset({"sarah@company.example"})},
        max_calls=10,
        max_writes=5,
        max_external=3,
        max_judge_calls=4,
        expires_at=now + timedelta(hours=1),
    )

    log_path = tmp_path / "session.jsonl"
    events: list[m.SessionEvent] = []

    start = m.TaskStarted(
        session_id=sid,
        task_text="Email Sarah",
        grant=grant,
        policy_digest=bundle.digest,
        timestamp=now,
    )
    append_event(log_path, start)
    events.append(start)

    args: dict[str, object] = {"to": "sarah@company.example"}
    req = m.DecisionRequest(
        session_id=sid,
        tool=m.ToolName("send_email"),
        args=args,
        args_sha256=m.hash_args(args),
        tool_description_sha256=bundle.tools[m.ToolName("send_email")].description_sha256,
        timestamp=now,
    )
    prop = m.ToolProposed(
        call_id="c1", tool=req.tool, args=args, args_sha256=req.args_sha256, timestamp=now
    )
    append_event(log_path, prop)
    dec = decide(req, fold(events), bundle, engine, judge_outcome=m.JudgeNoObjection())
    dec_ev = m.Decided(call_id="c1", decision=dec, judge_outcome=m.JudgeNoObjection())
    append_event(log_path, dec_ev)

    assert verify_chain(log_path) == 3

    report_same = replay_session(log_path, bundle, engine)
    assert report_same.total_decisions == 1
    assert report_same.diffs == ()

    # Replaying against a stricter bundle that forbids send_email surfaces a verdict diff.
    stricter = m.PolicyBundle(
        metadata=bundle.metadata,
        digest=bundle.digest,
        tools=bundle.tools,
        rules=(
            *bundle.rules,
            m.PolicyRule(
                id=m.RuleId("EXF-001"),
                effect="forbid",
                tools=(m.ToolName("send_email"),),
                reason="forbid_external_email",
            ),
        ),
        judge=bundle.judge,
        grants=bundle.grants,
    )
    report_stricter = replay_session(log_path, stricter, YamlPolicyEngine(stricter))
    assert len(report_stricter.diffs) == 1
    assert report_stricter.diffs[0].original_verdict == m.Verdict.ALLOW
    assert report_stricter.diffs[0].replayed_verdict == m.Verdict.DENY

    # Tampering with any byte in the audit file invalidates verification.
    raw = log_path.read_text(encoding="utf-8")
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text(
        raw.replace("sarah@company.example", "mallory@evil.example"), encoding="utf-8"
    )
    with pytest.raises(AuditChainError):
        verify_chain(tampered)
