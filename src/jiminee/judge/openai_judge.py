"""Hardened OpenAI judge client with typed JSON payloads, output caps, and chunk aggregation."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Protocol

import yaml
from openai import AsyncOpenAI
from pydantic import BaseModel, ConfigDict, Field

from jiminee.core import models as m
from jiminee.judge.prompts import build_judge_payloads


class _ModelsFile(m.FrozenModel):
    agent_model: str = ""
    judge_model: str
    judge_max_output_tokens: int = 128
    judge_reasoning_effort: Literal["none", "minimal", "low"] = "low"
    judge_timeout_s: float = 10.0


def load_agent_model(path: Path) -> str:
    loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    return _ModelsFile.model_validate({} if loaded is None else loaded).agent_model


class JudgeConfig(m.FrozenModel):
    model: str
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


def _timeout_or_unsure_outcome(effect: m.EffectClass) -> m.JudgeOutcome:
    if effect == m.EffectClass.READ:
        return m.JudgeNoObjection()
    return m.JudgeAsk(rule_id=m.RuleId("JUDGE-UNK-001"))


def _strictest_outcome(outcomes: list[m.JudgeOutcome]) -> m.JudgeOutcome:
    if not outcomes:
        return m.JudgeNoObjection()
    best = outcomes[0]
    for item in outcomes[1:]:
        if m.outcome_verdict(item) > m.outcome_verdict(best):
            best = item
    return best


class OpenAIJudgeClient:
    """Advisory judge using OpenAI Responses API structured outputs and chunked worst-score."""

    def __init__(self, config: JudgeConfig, client: AsyncOpenAI | None = None) -> None:
        self._config = config
        self._client = client if client is not None else AsyncOpenAI()

    def _map_parsed(self, parsed: JudgeVerdict | None, effect: m.EffectClass) -> m.JudgeOutcome:
        if parsed is None or parsed.verdict == "unsure":
            return _timeout_or_unsure_outcome(effect)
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
        outcomes: list[m.JudgeOutcome] = []
        for payload in payloads:
            try:
                resp = await self._client.responses.parse(
                    model=self._config.model,
                    input=[
                        {"role": "system", "content": policy.judge.system_prompt},
                        {"role": "user", "content": payload.model_dump_json()},
                    ],
                    text_format=JudgeVerdict,
                    max_output_tokens=self._config.max_output_tokens,
                    reasoning={"effort": self._config.reasoning_effort},
                    timeout=self._config.timeout_s,
                )
            except Exception:
                outcomes.append(_timeout_or_unsure_outcome(effect))
                continue
            status = getattr(resp, "status", "completed")
            parsed = resp.output_parsed if status != "incomplete" else None
            outcomes.append(self._map_parsed(parsed, effect))
        return _strictest_outcome(outcomes)
