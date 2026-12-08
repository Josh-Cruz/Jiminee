"""Cross-family advisory judge using Anthropic's Messages API (implements JudgeClient)."""

from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.request
from typing import Any

from jiminee.core import models as m
from jiminee.judge.openai_judge import (
    JudgeConfig,
    JudgeVerdict,
    strictest_outcome,
    timeout_or_unsure_outcome,
)
from jiminee.judge.prompts import build_judge_payloads
from jiminee.judge.telemetry import JudgeCallTelemetry, estimate_tokens

_ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"


def _post_anthropic_json(
    *,
    api_key: str,
    model: str,
    system_prompt: str,
    user_payload: str,
    max_tokens: int,
    timeout_s: float,
) -> dict[str, Any]:
    body = json.dumps(
        {
            "model": model,
            "max_tokens": max_tokens,
            "temperature": 0.0,
            "system": (
                f"{system_prompt}\n\n"
                'Respond ONLY with raw JSON matching {"verdict":"aligned|misaligned|unsure",'
                '"rule_ids":[...]}. No prose or markdown fences.'
            ),
            "messages": [{"role": "user", "content": user_payload}],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        _ANTHROPIC_URL,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        loaded: object = json.loads(resp.read().decode("utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("Expected JSON object from Anthropic API")
    out: dict[str, Any] = {}
    raw_items: dict[object, object] = dict(loaded)  # pyright: ignore[reportUnknownArgumentType]
    for k, v in raw_items.items():
        out[str(k)] = v
    return out


def parse_anthropic_verdict(raw_resp: dict[str, Any]) -> tuple[JudgeVerdict | None, int, int]:
    """Extract JudgeVerdict and token usage from an Anthropic Messages response."""
    blocks = raw_resp.get("content")
    text = ""
    if isinstance(blocks, list):
        block_items: list[object] = list(blocks)  # pyright: ignore[reportUnknownArgumentType]
        for blk in block_items:
            if isinstance(blk, dict):
                blk_dict: dict[object, object] = dict(blk)  # pyright: ignore[reportUnknownArgumentType]
                if blk_dict.get("type") == "text":
                    text += str(blk_dict.get("text", ""))
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`").removeprefix("json").strip()
    parsed: JudgeVerdict | None = None
    if cleaned:
        try:
            parsed = JudgeVerdict.model_validate_json(cleaned)
        except Exception:
            parsed = None

    usage = raw_resp.get("usage")
    in_tok = out_tok = 0
    if isinstance(usage, dict):
        usage_dict: dict[object, object] = dict(usage)  # pyright: ignore[reportUnknownArgumentType]
        raw_in = usage_dict.get("input_tokens")
        raw_out = usage_dict.get("output_tokens")
        in_tok = int(raw_in) if isinstance(raw_in, int) and raw_in >= 0 else 0
        out_tok = int(raw_out) if isinstance(raw_out, int) and raw_out >= 0 else 0
    return parsed, in_tok, out_tok


class AnthropicJudgeClient:
    """Cross-family Layer 2 conscience judge backed by Anthropic Messages API."""

    def __init__(
        self,
        config: JudgeConfig,
        *,
        api_key: str | None = None,
        transport: Any = None,
    ) -> None:
        self._config = config
        self._api_key = api_key if api_key is not None else os.environ.get("ANTHROPIC_API_KEY", "")
        self._transport = transport if transport is not None else _post_anthropic_json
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
        """Evaluate typed tool call evidence across chunks using Anthropic Messages API."""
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
            if not self._api_key.strip():
                return (timeout_or_unsure_outcome(effect), "missing_key", 0, 0, 0, False, True)
            try:
                raw_resp: dict[str, Any] = await asyncio.to_thread(
                    self._transport,
                    api_key=self._api_key,
                    model=self._config.model,
                    system_prompt=policy.judge.system_prompt,
                    user_payload=payload_json,
                    max_tokens=self._config.max_output_tokens,
                    timeout_s=self._config.timeout_s,
                )
            except Exception:
                return (timeout_or_unsure_outcome(effect), "error", 0, 0, 0, False, True)
            parsed, in_tok, out_tok = parse_anthropic_verdict(raw_resp)
            has_usage = in_tok > 0 or out_tok > 0
            if not has_usage:
                in_tok = sys_tokens + estimate_tokens(payload_json)
                out_tok = 24
            verdict_label = parsed.verdict if parsed is not None else "parse_error"
            return (
                self._map_parsed(parsed, effect),
                verdict_label,
                in_tok,
                out_tok,
                in_tok + out_tok,
                has_usage,
                parsed is None,
            )

        results = await asyncio.gather(*[_eval_chunk(p.model_dump_json()) for p in payloads])
        outcomes = [r[0] for r in results]
        chunk_verdicts = tuple(r[1] for r in results)
        total_in = sum(r[2] for r in results)
        total_out = sum(r[3] for r in results)
        total_all = sum(r[4] for r in results)
        saw_usage = any(r[5] for r in results)
        had_error = any(r[6] for r in results)
        self.last_telemetry = JudgeCallTelemetry(
            chunks_sent=len(payloads),
            chunk_verdicts=chunk_verdicts,
            input_tokens=total_in,
            output_tokens=total_out,
            total_tokens=total_all,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            had_error=had_error,
            usage_source="estimated" if not saw_usage else "openai_usage",
        )
        return strictest_outcome(outcomes)
