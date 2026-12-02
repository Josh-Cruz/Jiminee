"""Structured telemetry and cost accounting for judge calls and rule savings."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import Field

from jiminee.core import models as m
from jiminee.judge.prompts import build_judge_payloads

UsageSource = Literal["openai_usage", "estimated", "zero_local"]
JudgeStatus = Literal[
    "evaluated",
    "skipped_by_rules",
    "skipped_read",
    "skipped_budget",
    "offline",
    "timeout_or_error",
]
OutcomeName = Literal["allow", "ask", "deny", "none"]


class PricingRates(m.FrozenModel):
    """Editable per-million-token pricing used for session cost estimation."""

    input_per_1m_usd: float = Field(default=0.25, ge=0.0)
    output_per_1m_usd: float = Field(default=1.00, ge=0.0)

    def cost_usd(self, input_tokens: int, output_tokens: int) -> float:
        raw = (
            input_tokens * self.input_per_1m_usd + output_tokens * self.output_per_1m_usd
        ) / 1_000_000.0
        return round(raw, 6)


class JudgeCallTelemetry(m.FrozenModel):
    """Per-invocation token, chunk, and latency measurements from a judge client."""

    chunks_sent: int
    chunk_verdicts: tuple[str, ...]
    input_tokens: int
    output_tokens: int
    total_tokens: int
    latency_ms: float
    had_error: bool
    usage_source: UsageSource


class JudgeLogEntry(m.FrozenModel):
    """Immutable telemetry record appended once per evaluated tool call."""

    timestamp: datetime
    session_id: str
    call_id: str
    tool: str
    model: str
    status: JudgeStatus
    chunks_sent: int
    chunk_verdicts: tuple[str, ...]
    outcome: OutcomeName
    rule_id: str | None
    input_tokens: int
    output_tokens: int
    total_tokens: int
    usage_source: UsageSource
    latency_ms: float
    without_jiminee_chunks: int
    without_jiminee_input_tokens: int
    without_jiminee_output_tokens: int

    def with_costs(self, rates: PricingRates) -> dict[str, object]:
        with_usd = rates.cost_usd(self.input_tokens, self.output_tokens)
        without_usd = rates.cost_usd(
            self.without_jiminee_input_tokens, self.without_jiminee_output_tokens
        )
        saved_usd = round(max(0.0, without_usd - with_usd), 6)
        savings_pct = round((saved_usd / without_usd) * 100.0, 1) if without_usd > 0 else 0.0
        data = self.model_dump(mode="json")
        data["with_jiminee_usd"] = with_usd
        data["without_jiminee_usd"] = without_usd
        data["saved_usd"] = saved_usd
        data["savings_pct"] = savings_pct
        return data


def estimate_tokens(text: str) -> int:
    """Estimate BPE-equivalent tokens using a deterministic 4-chars-per-token approximation."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def estimate_baseline_tokens(
    request: m.DecisionRequest,
    view: m.SessionView,
    policy: m.PolicyBundle,
    *,
    chunk_chars: int = 500,
    max_chunks: int = 6,
    overlap_chars: int = 100,
    est_output_per_chunk: int = 32,
) -> tuple[int, int, int]:
    """Compute baseline (chunks, input_tokens, output_tokens) if every call hit the AI judge."""
    payloads = build_judge_payloads(
        request,
        view,
        chunk_chars=min(chunk_chars, policy.judge.chunk_chars),
        max_chunks=min(max_chunks, policy.judge.max_chunks),
        overlap_chars=overlap_chars,
    )
    sys_tokens = estimate_tokens(policy.judge.system_prompt)
    total_in = sum(sys_tokens + estimate_tokens(p.model_dump_json()) for p in payloads)
    total_out = len(payloads) * est_output_per_chunk
    return len(payloads), total_in, total_out


class JudgeLogger:
    """Append-only JSONL telemetry logger tracking judge usage and with-vs-without savings."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path
        self.entries: list[JudgeLogEntry] = []

    def record(self, entry: JudgeLogEntry) -> None:
        self.entries.append(entry)
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(entry.model_dump_json() + "\n")

    def summary(self, rates: PricingRates) -> dict[str, object]:
        total_calls = len(self.entries)
        calls_sent = sum(1 for e in self.entries if e.status in ("evaluated", "timeout_or_error"))
        calls_local = total_calls - calls_sent
        with_in = sum(e.input_tokens for e in self.entries)
        with_out = sum(e.output_tokens for e in self.entries)
        without_in = sum(e.without_jiminee_input_tokens for e in self.entries)
        without_out = sum(e.without_jiminee_output_tokens for e in self.entries)
        with_usd = rates.cost_usd(with_in, with_out)
        without_usd = rates.cost_usd(without_in, without_out)
        saved_usd = round(max(0.0, without_usd - with_usd), 6)
        savings_pct = round((saved_usd / without_usd) * 100.0, 1) if without_usd > 0 else 0.0
        scale = (1000.0 / total_calls) if total_calls > 0 else 0.0
        return {
            "total_calls": total_calls,
            "calls_resolved_locally": calls_local,
            "calls_sent_to_judge": calls_sent,
            "with_jiminee_tokens": with_in + with_out,
            "without_jiminee_tokens": without_in + without_out,
            "with_jiminee_usd": with_usd,
            "without_jiminee_usd": without_usd,
            "saved_usd": saved_usd,
            "savings_pct": savings_pct,
            "projected_with_per_1k_usd": round(with_usd * scale, 4),
            "projected_without_per_1k_usd": round(without_usd * scale, 4),
        }
