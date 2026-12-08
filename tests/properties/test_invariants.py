"""Property-based tests for lattice monotonicity, grant narrowing, and audit invariants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from jiminee.audit.chain import AuditChainError, append_event, verify_chain
from jiminee.audit.replay import replay_session
from jiminee.core import models as m
from jiminee.core.cascade import decide
from jiminee.core.session import GrantWideningError, fold, narrow_grant
from jiminee.policy.bundle import load_bundle
from jiminee.policy.engine import YamlPolicyEngine

_VERDICTS = st.sampled_from([m.Verdict.ALLOW, m.Verdict.ASK, m.Verdict.DENY])
_JUDGE_OUTCOMES = st.one_of(
    st.just(m.JudgeNoObjection()),
    st.just(m.JudgeAsk(rule_id=m.RuleId("JUDGE-UNK-001"))),
    st.just(m.JudgeDeny(rule_id=m.RuleId("JUDGE-MIS-001"))),
)
_REPO_POLICY = Path(__file__).resolve().parents[2] / "policy"


@given(a=_VERDICTS, b=_VERDICTS, c=_VERDICTS)
def test_verdict_join_is_monotone_and_associative(a: m.Verdict, b: m.Verdict, c: m.Verdict) -> None:
    assert m.verdict_join(a, b) >= a
    assert m.verdict_join(a, b) >= b
    assert m.verdict_join(m.verdict_join(a, b), c) == m.verdict_join(a, m.verdict_join(b, c))


@given(judge=_JUDGE_OUTCOMES)
def test_judge_outcome_never_lowers_ask_or_deny(judge: m.JudgeOutcome) -> None:
    j_v = m.outcome_verdict(judge)
    assert m.verdict_join(m.Verdict.ASK, j_v) >= m.Verdict.ASK
    assert m.verdict_join(m.Verdict.DENY, j_v) == m.Verdict.DENY


@given(
    delta_calls=st.integers(min_value=1, max_value=5),
    extra_email=st.text(
        alphabet=st.characters(whitelist_categories=("Ll",)), min_size=3, max_size=8
    ),
)
def test_narrow_grant_rejects_any_widening(delta_calls: int, extra_email: str) -> None:
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    base = m.Grant(
        principal="user",
        allowed_tools=frozenset({m.ToolName("send_email")}),
        allowed_destinations={m.DestinationKind.EMAIL: frozenset({"sarah@company.example"})},
        max_calls=5,
        max_writes=5,
        max_external=2,
        max_judge_calls=2,
        expires_at=now + timedelta(hours=1),
    )
    wider_budget = base.model_copy(update={"max_calls": base.max_calls + delta_calls})
    with pytest.raises(GrantWideningError):
        narrow_grant(base, wider_budget)

    wider_dest = base.model_copy(
        update={
            "allowed_destinations": {
                m.DestinationKind.EMAIL: frozenset(
                    {"sarah@company.example", f"{extra_email}@evil.example"}
                )
            }
        }
    )
    with pytest.raises(GrantWideningError):
        narrow_grant(base, wider_dest)


@settings(max_examples=25)
@given(
    email=st.sampled_from(["sarah@company.example", "other@partner.example"]),
    judge=_JUDGE_OUTCOMES,
    flip_offset=st.integers(min_value=0, max_value=80),
)
def test_audit_chain_tamper_and_replay_determinism(
    email: str, judge: m.JudgeOutcome, flip_offset: int
) -> None:
    bundle = load_bundle(_REPO_POLICY, require_signature=False)
    engine = YamlPolicyEngine(bundle)
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    sid = m.SessionId("00000000-0000-4000-8000-000000000040")
    grant = m.Grant(
        principal="user",
        allowed_tools=frozenset({m.ToolName("send_email")}),
        allowed_destinations={m.DestinationKind.EMAIL: frozenset({"sarah@company.example"})},
        max_calls=10,
        max_writes=5,
        max_external=3,
        max_judge_calls=4,
        expires_at=now + timedelta(hours=1),
    )
    with TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "audit.jsonl"
        start = m.TaskStarted(
            session_id=sid,
            task_text="Email",
            grant=grant,
            policy_digest=bundle.digest,
            timestamp=now,
        )
        append_event(log_path, start)
        args: dict[str, object] = {"to": email}
        req = m.DecisionRequest(
            session_id=sid,
            tool=m.ToolName("send_email"),
            args=args,
            args_sha256=m.hash_args(args),
            tool_description_sha256=bundle.tools[m.ToolName("send_email")].description_sha256,
            timestamp=now,
        )
        append_event(
            log_path,
            m.ToolProposed(
                call_id="c1", tool=req.tool, args=args, args_sha256=req.args_sha256, timestamp=now
            ),
        )
        dec = decide(req, fold([start]), bundle, engine, judge_outcome=judge)
        append_event(log_path, m.Decided(call_id="c1", decision=dec, judge_outcome=judge))

        rep = replay_session(log_path, bundle, engine)
        assert rep.diffs == ()
        assert rep.original_counts == rep.replayed_counts

        raw = bytearray(log_path.read_bytes())
        idx = flip_offset % (len(raw) - 1)
        if raw[idx] == ord("\n"):
            idx = max(0, idx - 1)
        raw[idx] = ord("X") if raw[idx] != ord("X") else ord("Y")
        bad_path = Path(tmp) / "bad.jsonl"
        bad_path.write_bytes(bytes(raw))
        with pytest.raises(AuditChainError):
            verify_chain(bad_path)
