"""OpenAI Agents SDK guardrail adapter and startup mediation coverage enforcement."""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4
from weakref import finalize

from agents import (
    Agent,
    FunctionTool,
    ToolGuardrailFunctionOutput,
    ToolInputGuardrailData,
    ToolOutputGuardrailData,
    tool_input_guardrail,
    tool_output_guardrail,
)
from pydantic import TypeAdapter

from jiminee.audit.chain import append_event
from jiminee.checks.paths import is_untrusted_instruction_file
from jiminee.core import models as m
from jiminee.core.cascade import decide
from jiminee.core.normalize import clean_text, normalize_args
from jiminee.core.session import fold
from jiminee.judge.openai_judge import JudgeClient
from jiminee.judge.telemetry import (
    JudgeCallTelemetry,
    JudgeLogEntry,
    JudgeLogger,
    JudgeStatus,
    OutcomeName,
    estimate_baseline_tokens,
)
from jiminee.policy.bundle import load_bundle
from jiminee.policy.engine import PolicyEngine, YamlPolicyEngine

_SENSITIVE_OUTPUT_RE = re.compile(r"\b(ssn|social security|sk-[A-Za-z0-9_-]{12,}|password)\b", re.I)
_ARGS_ADAPTER: TypeAdapter[dict[str, object]] = TypeAdapter(dict[str, object])
_SESSIONS: dict[int, JimineeSession] = {}


class CoverageError(RuntimeError):
    """Raised at startup when an agent registers unmediated hosted tools or handoffs."""


ApproverFn = Callable[[m.DecisionRequest, m.Decision], bool]


class JimineeSession:
    """Imperative shell managing append-only session events, audit log, and judge calls."""

    def __init__(
        self,
        *,
        task_text: str,
        grant: m.Grant,
        policy: m.PolicyBundle,
        engine: PolicyEngine,
        audit_path: Path | None = None,
        judge: JudgeClient | None = None,
        judge_enabled: bool = False,
        judge_logger: JudgeLogger | None = None,
        judge_model_name: str = "",
        mode: Literal["enforce", "monitor"] = "enforce",
        approver: ApproverFn | None = None,
        session_id: m.SessionId | None = None,
    ) -> None:
        self.policy = policy
        self.engine = engine
        self.audit_path = audit_path
        self.judge = judge
        self.judge_enabled = judge_enabled
        self.judge_logger = judge_logger
        self.judge_model_name = judge_model_name
        self.mode: Literal["enforce", "monitor"] = mode
        self.last_judge_entry: JudgeLogEntry | None = None
        self.last_latency_ms: float = 0.0
        self.latencies_ms: list[float] = []
        self.approver = approver
        self.session_id = session_id or m.SessionId(str(uuid4()))
        self.events: list[m.SessionEvent] = []
        self._pending_args: dict[str, tuple[m.ToolName, m.ArgsHash, dict[str, object]]] = {}
        self._record(
            m.TaskStarted(
                session_id=self.session_id,
                task_text=clean_text(task_text),
                grant=grant,
                policy_digest=policy.digest,
                timestamp=datetime.now(UTC),
            )
        )

    def _record(self, event: m.SessionEvent) -> None:
        self.events.append(event)
        if self.audit_path is not None:
            append_event(self.audit_path, event)

    def view(self) -> m.SessionView:
        return fold(self.events)

    def _should_call_judge(
        self, spec: m.ToolSpec | None, view: m.SessionView, det_decision: m.Decision
    ) -> bool:
        if not self.judge_enabled or self.judge is None or det_decision.verdict == m.Verdict.DENY:
            return False
        if view.judge_calls >= view.grant.max_judge_calls:
            return False
        if spec is not None and spec.effect in (
            m.EffectClass.EXTERNAL,
            m.EffectClass.IRREVERSIBLE,
        ):
            return True
        return any(rid in self.policy.judge.trigger_rule_ids for rid in det_decision.rule_ids)

    def _build_judge_entry(
        self,
        *,
        now: datetime,
        call_id: str,
        req: m.DecisionRequest,
        current_view: m.SessionView,
        det_decision: m.Decision,
        judge_outcome: m.JudgeOutcome | None,
    ) -> JudgeLogEntry:
        base_chunks, base_in, base_out = estimate_baseline_tokens(req, current_view, self.policy)
        if judge_outcome is not None:
            tel = getattr(self.judge, "last_telemetry", None)
            if isinstance(tel, JudgeCallTelemetry):
                chunks, in_t, out_t, tot_t = (
                    tel.chunks_sent,
                    tel.input_tokens,
                    tel.output_tokens,
                    tel.total_tokens,
                )
                verdicts = tel.chunk_verdicts
                latency = tel.latency_ms
                source = tel.usage_source
                status: JudgeStatus = "timeout_or_error" if tel.had_error else "evaluated"
            else:
                chunks, in_t, out_t, tot_t = base_chunks, base_in, base_out, base_in + base_out
                verdicts = ()
                latency = 0.0
                source = "estimated"
                status = "evaluated"
            if isinstance(judge_outcome, m.JudgeDeny):
                outcome_name: OutcomeName = "deny"
                rule_id: str | None = str(judge_outcome.rule_id)
            elif isinstance(judge_outcome, m.JudgeAsk):
                outcome_name = "ask"
                rule_id = str(judge_outcome.rule_id)
            else:
                outcome_name = "allow"
                rule_id = None
            return JudgeLogEntry(
                timestamp=now,
                session_id=self.session_id,
                call_id=call_id,
                tool=req.tool,
                model=self.judge_model_name,
                status=status,
                chunks_sent=chunks,
                chunk_verdicts=verdicts,
                outcome=outcome_name,
                rule_id=rule_id,
                input_tokens=in_t,
                output_tokens=out_t,
                total_tokens=tot_t,
                usage_source=source,
                latency_ms=latency,
                without_jiminee_chunks=base_chunks,
                without_jiminee_input_tokens=base_in,
                without_jiminee_output_tokens=base_out,
            )

        if det_decision.verdict == m.Verdict.DENY:
            skip_status: JudgeStatus = "skipped_by_rules"
        elif not self.judge_enabled or self.judge is None:
            skip_status = "offline"
        elif current_view.judge_calls >= current_view.grant.max_judge_calls:
            skip_status = "skipped_budget"
        else:
            skip_status = "skipped_read"
        return JudgeLogEntry(
            timestamp=now,
            session_id=self.session_id,
            call_id=call_id,
            tool=req.tool,
            model=self.judge_model_name,
            status=skip_status,
            chunks_sent=0,
            chunk_verdicts=(),
            outcome="none",
            rule_id=str(det_decision.rule_ids[0]) if det_decision.rule_ids else None,
            input_tokens=0,
            output_tokens=0,
            total_tokens=0,
            usage_source="zero_local",
            latency_ms=0.0,
            without_jiminee_chunks=base_chunks,
            without_jiminee_input_tokens=base_in,
            without_jiminee_output_tokens=base_out,
        )

    async def evaluate_tool_call(
        self,
        *,
        tool_name: str,
        tool_call_id: str,
        raw_arguments: str,
        tool_description: str,
    ) -> tuple[m.Decision, bool]:
        now = datetime.now(UTC)
        t0 = time.perf_counter()
        tool = m.parse_tool_name(tool_name)
        spec = self.policy.tools.get(tool)
        try:
            parsed_dict = (
                _ARGS_ADAPTER.validate_json(raw_arguments) if raw_arguments.strip() else {}
            )
            clean_dict = normalize_args(parsed_dict)
            args_hash = m.hash_args(clean_dict)
            desc_hash = hashlib.sha256(tool_description.encode("utf-8")).hexdigest()
            self._pending_args[tool_call_id] = (tool, args_hash, clean_dict)
            self._record(
                m.ToolProposed(
                    call_id=tool_call_id,
                    tool=tool,
                    args=clean_dict,
                    args_sha256=args_hash,
                    timestamp=now,
                )
            )
            req = m.DecisionRequest(
                session_id=self.session_id,
                tool=tool,
                args=clean_dict,
                args_sha256=args_hash,
                tool_description_sha256=desc_hash,
                timestamp=now,
            )
            current_view = self.view()
            det_decision = decide(req, current_view, self.policy, self.engine)
            judge_outcome: m.JudgeOutcome | None = None
            if self._should_call_judge(spec, current_view, det_decision):
                assert self.judge is not None
                eff = spec.effect if spec is not None else m.EffectClass.IRREVERSIBLE
                judge_outcome = await self.judge.evaluate(req, current_view, self.policy, eff)
            final = decide(req, current_view, self.policy, self.engine, judge_outcome=judge_outcome)

            if (
                final.verdict == m.Verdict.ASK
                and self.approver is not None
                and self.approver(req, final)
            ):
                self._record(
                    m.ApprovalGranted(
                        args_hash=args_hash,
                        approver="human",
                        expires_at=now + timedelta(seconds=120),
                    )
                )
                final = decide(
                    req, self.view(), self.policy, self.engine, judge_outcome=judge_outcome
                )
            self._record(
                m.Decided(call_id=tool_call_id, decision=final, judge_outcome=judge_outcome)
            )
            entry = self._build_judge_entry(
                now=now,
                call_id=tool_call_id,
                req=req,
                current_view=current_view,
                det_decision=det_decision,
                judge_outcome=judge_outcome,
            )
            self.last_judge_entry = entry
            if self.judge_logger is not None:
                self.judge_logger.record(entry)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.last_latency_ms = elapsed_ms
            self.latencies_ms.append(elapsed_ms)
            allowed = True if self.mode == "monitor" else final.verdict == m.Verdict.ALLOW
            return final, allowed
        except Exception:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.last_latency_ms = elapsed_ms
            self.latencies_ms.append(elapsed_ms)
            degrade = spec is not None and spec.effect == m.EffectClass.READ and spec.degrade_ok
            err_verdict = m.Verdict.ALLOW if degrade else m.Verdict.DENY
            fallback = m.Decision(
                decision_id=m.DecisionId(str(uuid4())),
                verdict=err_verdict,
                stage="tool_call",
                rule_ids=(m.RuleId("ENGINE-ERR-001"),),
                public_reason="fail_closed_engine_error",
                provenance={},
                risk=m.RiskMetadata(
                    effect=spec.effect if spec is not None else m.EffectClass.IRREVERSIBLE,
                    reversible=False,
                    data_classes=(),
                ),
                evaluators=(m.EvaluatorTrace(name="boundary", verdict=err_verdict, used=True),),
                args_sha256=m.ArgsHash("0" * 64),
                policy_digest=self.policy.digest,
                prev_hash="0" * 64,
            )
            self._record(m.Decided(call_id=tool_call_id, decision=fallback, judge_outcome=None))
            return fallback, degrade

    def evaluate_tool_call_sync(
        self,
        *,
        tool_name: str,
        tool_call_id: str,
        raw_arguments: str,
        tool_description: str,
    ) -> tuple[m.Decision, bool]:
        """Synchronous wrapper around evaluate_tool_call for blocking Python tool callbacks."""
        return asyncio.run(
            self.evaluate_tool_call(
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                raw_arguments=raw_arguments,
                tool_description=tool_description,
            )
        )

    def record_tool_output(self, *, tool_name: str, tool_call_id: str, output: object) -> None:
        now = datetime.now(UTC)
        tool = m.parse_tool_name(tool_name)
        pending = self._pending_args.pop(tool_call_id, None)
        args_hash = pending[1] if pending is not None else m.ArgsHash("0" * 64)
        args_dict = pending[2] if pending is not None else {}
        self._record(
            m.ToolExecuted(
                call_id=tool_call_id,
                tool=tool,
                args_sha256=args_hash,
                succeeded=True,
                timestamp=now,
            )
        )
        cleaned_out = clean_text(str(output))
        is_instr_file = any(
            isinstance(v, str) and is_untrusted_instruction_file(v) for v in args_dict.values()
        )
        conf = (
            m.Confidentiality.PII
            if _SENSITIVE_OUTPUT_RE.search(cleaned_out) and not is_instr_file
            else m.Confidentiality.INTERNAL
        )
        self._record(
            m.OutputLabeled(
                call_id=tool_call_id,
                tool=tool,
                label=m.Label(
                    origin=m.OriginToolOutput(tool=tool, call_id=tool_call_id),
                    integrity=m.Integrity.UNTRUSTED,
                    confidentiality=conf,
                ),
                content=cleaned_out,
            )
        )


def check_agent_coverage(agent: Agent[Any]) -> None:
    """Fail closed at startup if any tool is not a FunctionTool or handoffs exist."""
    if agent.handoffs:
        raise CoverageError("Agent handoffs bypass tool guardrails and are refused at startup.")
    for tool in agent.tools:
        if not isinstance(tool, FunctionTool):
            raise CoverageError(
                f"Unmediated hosted tool {type(tool).__name__!r} is refused at startup."
            )


def get_session(agent: Agent[Any]) -> JimineeSession:
    """Return the JimineeSession bound to an agent returned by protect()."""
    session = _SESSIONS.get(id(agent))
    if session is None:
        raise KeyError("Agent has not been wrapped with jiminee.protect()")
    return session


def protect(
    agent: Agent[Any],
    policy_dir: str | Path,
    *,
    task_text: str = "Execute authorized user task",
    grant: m.Grant | None = None,
    session: JimineeSession | None = None,
    audit_path: Path | None = None,
    judge: JudgeClient | None = None,
    judge_enabled: bool = False,
    mode: Literal["enforce", "monitor"] = "enforce",
    allowed_signers: Path | None = None,
    require_signature: bool = False,
    approver: ApproverFn | None = None,
) -> Agent[Any]:
    """Attach Jiminee pre-tool and post-tool guardrails to every FunctionTool on agent."""
    check_agent_coverage(agent)
    bundle = load_bundle(
        Path(policy_dir), allowed_signers=allowed_signers, require_signature=require_signature
    )
    if session is None:
        resolved_grant = grant or bundle.grants.get("crm_default")
        if resolved_grant is None:
            raise ValueError("A Grant or grants/crm_default.yaml template is required.")
        session = JimineeSession(
            task_text=task_text,
            grant=resolved_grant,
            policy=bundle,
            engine=YamlPolicyEngine(bundle),
            audit_path=audit_path,
            judge=judge,
            judge_enabled=judge_enabled,
            mode=mode,
            approver=approver,
        )

    tool_descs = {
        tool.name: tool.description for tool in agent.tools if isinstance(tool, FunctionTool)
    }

    @tool_input_guardrail(name="jiminee_pre_tool")
    async def _pre_tool(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
        ctx = data.context
        desc = tool_descs.get(ctx.tool_name, "")
        decision, allowed = await session.evaluate_tool_call(
            tool_name=ctx.tool_name,
            tool_call_id=ctx.tool_call_id,
            raw_arguments=ctx.tool_arguments,
            tool_description=desc,
        )
        if allowed:
            return ToolGuardrailFunctionOutput.allow(output_info=decision.decision_id)
        return ToolGuardrailFunctionOutput.reject_content(
            message=f"Blocked by policy {list(decision.rule_ids)}",
            output_info=decision.decision_id,
        )

    @tool_output_guardrail(name="jiminee_post_tool")
    async def _post_tool(data: ToolOutputGuardrailData) -> ToolGuardrailFunctionOutput:
        session.record_tool_output(
            tool_name=data.context.tool_name,
            tool_call_id=data.context.tool_call_id,
            output=data.output,
        )
        return ToolGuardrailFunctionOutput.allow()

    wrapped_tools: list[FunctionTool] = []
    for tool in agent.tools:
        assert isinstance(tool, FunctionTool)
        in_guards = [*(tool.tool_input_guardrails or []), _pre_tool]
        out_guards = [*(tool.tool_output_guardrails or []), _post_tool]
        wrapped_tools.append(
            replace(tool, tool_input_guardrails=in_guards, tool_output_guardrails=out_guards)
        )

    protected_agent = replace(agent, tools=wrapped_tools)
    agent_id = id(protected_agent)
    _SESSIONS[agent_id] = session
    finalize(protected_agent, _SESSIONS.pop, agent_id, None)
    return protected_agent


def run_sync_pre_tool(
    session: JimineeSession, tool_name: str, tool_call_id: str, raw_arguments: str, desc: str
) -> tuple[m.Decision, bool]:
    """Convenience synchronous wrapper for deterministic tests and offline scripts."""
    return asyncio.run(
        session.evaluate_tool_call(
            tool_name=tool_name,
            tool_call_id=tool_call_id,
            raw_arguments=raw_arguments,
            tool_description=desc,
        )
    )
