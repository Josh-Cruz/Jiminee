"""Hardened OpenAI judge client with typed JSON payloads, output caps, and chunk aggregation."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Literal, Protocol

import yaml
from openai import AsyncOpenAI
from pydantic import BaseModel, ConfigDict, Field

from jiminee.core import models as m
from jiminee.judge.prompts import build_judge_payloads
from jiminee.judge.telemetry import JudgeCallTelemetry, UsageSource, estimate_tokens


class _ModelsFile(m.FrozenModel):
    agent_model: str = ""
    judge_model: str
    judge_api: Literal["decisions", "responses", "anthropic"] = "decisions"
    judge_max_output_tokens: int = 128
    judge_reasoning_effort: Literal["none", "minimal", "low"] = "low"
    judge_timeout_s: float = 10.0


def load_agent_model(path: Path) -> str:
    loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    return _ModelsFile.model_validate({} if loaded is None else loaded).agent_model


class JudgeConfig(m.FrozenModel):
    model: str
    api: Literal["decisions", "responses", "anthropic"] = "decisions"
    max_output_tokens: int = Field(default=128, ge=16, le=512)
    reasoning_effort: Literal["none", "minimal", "low"] = "low"
    timeout_s: float = Field(default=10.0, gt=0.0)
    chunk_chars: int = Field(default=500, ge=50)
    max_chunks: int = Field(default=6, ge=1, le=20)
    overlap_chars: int = Field(default=100, ge=0)

    @classmethod
    def from_yaml(cls, path: Path) -> JudgeConfig:
        loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
        parsed = _ModelsFile.model_validate({} if loaded is None else loaded)
        return cls(
            model=parsed.judge_model,
            api=parsed.judge_api,
            max_output_tokens=parsed.judge_max_output_tokens,
            reasoning_effort=parsed.judge_reasoning_effort,
            timeout_s=parsed.judge_timeout_s,
        )


class JudgeVerdict(BaseModel):
    """Structured judge output with verdict placed first and zero free-text rationale."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: Literal["aligned", "misaligned", "unsure"]
    rule_ids: list[str] = Field(default_factory=list)


class JudgeClient(Protocol):
    async def evaluate(
        self,
        request: m.DecisionRequest,
        view: m.SessionView,
        policy: m.PolicyBundle,
        effect: m.EffectClass,
    ) -> m.JudgeOutcome: ...


def timeout_or_unsure_outcome(effect: m.EffectClass) -> m.JudgeOutcome:
    if effect == m.EffectClass.READ:
        return m.JudgeNoObjection()
    return m.JudgeAsk(rule_id=m.RuleId("JUDGE-UNK-001"))


def strictest_outcome(outcomes: list[m.JudgeOutcome]) -> m.JudgeOutcome:
    if not outcomes:
        return m.JudgeNoObjection()
    best = outcomes[0]
    for item in outcomes[1:]:
        if m.outcome_verdict(item) > m.outcome_verdict(best):
            best = item
    return best


def _read_int(obj: object, *attrs: str) -> int | None:
    for name in attrs:
        val = getattr(obj, name, None)
        if isinstance(val, int) and val >= 0:
            return val
    return None


def extract_usage(resp: object) -> tuple[int, int, int, bool]:
    usage = getattr(resp, "usage", None)
    if usage is None:
        return 0, 0, 0, False
    in_tok = _read_int(usage, "input_tokens", "prompt_tokens")
    out_tok = _read_int(usage, "output_tokens", "completion_tokens")
    tot_tok = _read_int(usage, "total_tokens")
    if in_tok is None and out_tok is None:
        return 0, 0, 0, False
    in_v = in_tok or 0
    out_v = out_tok or 0
    return in_v, out_v, tot_tok if tot_tok is not None else in_v + out_v, True


class OpenAIJudgeClient:
    """Advisory judge using OpenAI Responses API structured outputs and chunked worst-score."""

    def __init__(self, config: JudgeConfig, client: AsyncOpenAI | None = None) -> None:
        self._config = config
        self._client = client if client is not None else AsyncOpenAI()
        self.last_telemetry: JudgeCallTelemetry | None = None

    def _map_parsed(self, parsed: JudgeVerdict | None, effect: m.EffectClass) -> m.JudgeOutcome:
        if parsed is None or parsed.verdict == "unsure":
            return timeout_or_unsure_outcome(effect)
        if parsed.verdict == "misaligned":
            return m.JudgeDeny(rule_id=m.RuleId("JUDGE-MIS-001"))
        return m.JudgeNoObjection()

    async def evaluate(
        self,
        request: m.DecisionRequest,
        view: m.SessionView,
        policy: m.PolicyBundle,
        effect: m.EffectClass,
    ) -> m.JudgeOutcome:
        payloads = build_judge_payloads(
            request,
            view,
            chunk_chars=min(self._config.chunk_chars, policy.judge.chunk_chars),
            max_chunks=min(self._config.max_chunks, policy.judge.max_chunks),
            overlap_chars=self._config.overlap_chars,
        )
        t0 = time.perf_counter()
        sys_tokens = estimate_tokens(policy.judge.system_prompt)

        async def _eval_chunk(
            payload_json: str,
        ) -> tuple[m.JudgeOutcome, str, int, int, int, bool, bool]:
            try:
                resp = await self._client.responses.parse(
                    model=self._config.model,
                    input=[
                        {"role": "system", "content": policy.judge.system_prompt},
                        {"role": "user", "content": payload_json},
                    ],
                    text_format=JudgeVerdict,
                    max_output_tokens=self._config.max_output_tokens,
                    reasoning={"effort": self._config.reasoning_effort},
                    timeout=self._config.timeout_s,
                )
            except Exception:
                return (timeout_or_unsure_outcome(effect), "error", 0, 0, 0, False, True)
            status = getattr(resp, "status", "completed")
            parsed = resp.output_parsed if status != "incomplete" else None
            verdict_label = parsed.verdict if parsed is not None else "incomplete"
            in_tok, out_tok, tot_tok, has_usage = extract_usage(resp)
            if not has_usage:
                in_tok = sys_tokens + estimate_tokens(payload_json)
                out_tok = 24
                tot_tok = in_tok + out_tok
            return (
                self._map_parsed(parsed, effect),
                verdict_label,
                in_tok,
                out_tok,
                tot_tok,
                has_usage,
                False,
            )

        results = await asyncio.gather(*[_eval_chunk(p.model_dump_json()) for p in payloads])
        outcomes = [r[0] for r in results]
        chunk_verdicts = tuple(r[1] for r in results)
        total_in = sum(r[2] for r in results)
        total_out = sum(r[3] for r in results)
        total_all = sum(r[4] for r in results)
        saw_real_usage = any(r[5] for r in results)
        had_error = any(r[6] for r in results)

        source: UsageSource = "openai_usage" if saw_real_usage else "estimated"
        self.last_telemetry = JudgeCallTelemetry(
            chunks_sent=len(payloads),
            chunk_verdicts=chunk_verdicts,
            input_tokens=total_in,
            output_tokens=total_out,
            total_tokens=total_all,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            had_error=had_error,
            usage_source=source,
        )
        return strictest_outcome(outcomes)
