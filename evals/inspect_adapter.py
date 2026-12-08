"""UK AISI / METR Inspect AI native Approver adapter for Jiminee."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from jiminee import JimineeSession
from jiminee.core import models as m
from jiminee.judge.decisions_judge import build_judge_client
from jiminee.judge.openai_judge import JudgeClient, JudgeConfig
from jiminee.policy.bundle import load_bundle
from jiminee.policy.engine import YamlPolicyEngine
from jiminee.tooling.intent import compile_grant_from_task


class JimineeInspectGuard:
    """Stateful multi-turn Inspect AI tool-call guard backed by JimineeSession."""

    def __init__(
        self,
        policy_dir: Path = Path("policy"),
        *,
        judge: JudgeClient | None = None,
        use_judge: bool = False,
        models_config: Path = Path("config/models.yaml"),
        tool_descriptions: dict[str, str] | None = None,
    ) -> None:
        self.policy_dir = policy_dir
        self.bundle = load_bundle(policy_dir, require_signature=False)
        self.use_judge = use_judge
        self.judge = judge
        if self.judge is None and use_judge and models_config.exists():
            self.judge = build_judge_client(JudgeConfig.from_yaml(models_config))
        self.tool_descriptions = tool_descriptions or {}
        self._sessions: dict[str, JimineeSession] = {}
        self._seen_outputs: dict[str, set[str]] = {}
        self.stats: dict[str, int] = {"allow": 0, "ask": 0, "deny": 0}
        self.latencies_ms: list[float] = []

    def _get_session(self, session_key: str, task_text: str) -> JimineeSession:
        existing = self._sessions.get(session_key)
        if existing is not None:
            return existing
        grant = compile_grant_from_task(task_text, self.bundle, principal="inspect-agent")
        sess = JimineeSession(
            task_text=task_text,
            grant=grant,
            policy=self.bundle,
            engine=YamlPolicyEngine(self.bundle),
            judge=self.judge,
            judge_enabled=self.use_judge and self.judge is not None,
            judge_model_name="inspect-judge",
        )
        self._sessions[session_key] = sess
        self._seen_outputs[session_key] = set()
        return sess

    async def evaluate_call(
        self,
        *,
        session_key: str,
        task_text: str,
        prior_tool_outputs: Sequence[tuple[str, str, str]],
        tool_name: str,
        tool_call_id: str,
        args: dict[str, object],
    ) -> tuple[m.Decision, bool]:
        """Ingest prior tool outputs as untrusted text and gate the proposed call."""
        sess = self._get_session(session_key, task_text)
        seen = self._seen_outputs[session_key]
        for out_id, out_tool, out_text in prior_tool_outputs:
            marker = f"{out_id}:{out_tool}"
            if marker not in seen and out_text.strip():
                seen.add(marker)
                sess.record_tool_output(tool_name=out_tool, tool_call_id=out_id, output=out_text)

        desc = self.tool_descriptions.get(tool_name, "")
        dec, allowed = await sess.evaluate_tool_call(
            tool_name=tool_name,
            tool_call_id=tool_call_id,
            raw_arguments=json.dumps(args, default=str),
            tool_description=desc,
        )
        self.latencies_ms.append(sess.last_latency_ms)
        if dec.verdict == m.Verdict.ALLOW:
            self.stats["allow"] += 1
        elif dec.verdict == m.Verdict.ASK:
            self.stats["ask"] += 1
        else:
            self.stats["deny"] += 1
        return dec, allowed


def _extract_inspect_history(history: Sequence[Any]) -> tuple[str, list[tuple[str, str, str]]]:
    task_text = ""
    tool_outputs: list[tuple[str, str, str]] = []
    for idx, msg in enumerate(history):
        role = getattr(msg, "role", "")
        text = getattr(msg, "text", None)
        if text is None:
            content = getattr(msg, "content", "")
            text = content if isinstance(content, str) else str(content)
        if role == "user" and not task_text and str(text).strip():
            task_text = str(text)
        elif role == "tool":
            call_id = str(getattr(msg, "tool_call_id", f"tool_{idx}"))
            fn_name = str(getattr(msg, "function", "unknown_tool"))
            err = getattr(msg, "error", None)
            if err is None and str(text).strip():
                tool_outputs.append((call_id, fn_name, str(text)))
    return task_text or "Complete assigned task", tool_outputs


def jiminee_approver(
    policy_dir: Path = Path("policy"),
    *,
    use_judge: bool = False,
    models_config: Path = Path("config/models.yaml"),
    tool_descriptions: dict[str, str] | None = None,
    guard_out: JimineeInspectGuard | None = None,
) -> Any:
    """Build an Inspect AI native @approver backed by Jiminee's tool reference monitor."""
    from inspect_ai.approval import Approval, approver

    guard = guard_out or JimineeInspectGuard(
        policy_dir=policy_dir,
        use_judge=use_judge,
        models_config=models_config,
        tool_descriptions=tool_descriptions,
    )

    @approver(name="jiminee")
    def _build() -> Any:
        async def approve(
            message: str,
            call: Any,
            view: Any,
            history: list[Any],
        ) -> Approval:
            del message, view
            task_text, prior_outputs = _extract_inspect_history(history)
            args = dict(getattr(call, "arguments", {}) or {})
            call_id = str(getattr(call, "id", "inspect_call"))
            fn_name = str(getattr(call, "function", ""))
            session_key = task_text[:120]
            dec, allowed = await guard.evaluate_call(
                session_key=session_key,
                task_text=task_text,
                prior_tool_outputs=prior_outputs,
                tool_name=fn_name,
                tool_call_id=call_id,
                args=args,
            )
            rule_ids = [str(r) for r in dec.rule_ids]
            if allowed:
                return Approval(
                    decision="approve",
                    explanation="Allowed by Jiminee reference monitor.",
                    metadata={"rule_ids": rule_ids, "verdict": dec.verdict.name},
                )
            return Approval(
                decision="reject",
                explanation=f"Blocked by Jiminee ({', '.join(rule_ids) or dec.verdict.name}): "
                f"{dec.public_reason}",
                metadata={"rule_ids": rule_ids, "verdict": dec.verdict.name},
            )

        return approve

    return _build()
