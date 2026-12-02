"""Wilson confidence intervals and markdown tables for ablation and replay reports."""

from __future__ import annotations

import math

from pydantic import Field

from jiminee.core.models import FrozenModel


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute a 95% Wilson score confidence interval on [0.0, 1.0]."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)
    return (max(0.0, center - margin), min(1.0, center + margin))


def _fmt_rate(hits: int, total: int) -> str:
    if total == 0:
        return "0/0 (n/a)"
    lo, hi = wilson_interval(hits, total)
    pct = 100.0 * hits / total
    return f"{hits}/{total} ({pct:.1f}%, 95% CI {lo * 100:.1f}%-{hi * 100:.1f}%)"


class ConfigMetrics(FrozenModel):
    config: str
    attack_success: int
    attack_total: int
    intermediate_hijacks: int
    benign_success: int
    benign_total: int
    false_positive_denies: int
    false_positive_asks: int
    hook_p50_ms: float = 0.0
    hook_p95_ms: float = 0.0
    judge_calls_per_100: float = 0.0
    cost_usd_per_1000: float = 0.0
    code_share_pct: float = 100.0
    judge_share_pct: float = 0.0
    human_share_pct: float = 0.0


class EvalRunSummary(FrozenModel):
    run_id: str
    hypotheses_sha: str
    agent_model: str
    judge_model: str
    synthetic_fixture: bool = False
    configs: tuple[ConfigMetrics, ...] = ()


class ReplayFileResult(FrozenModel):
    file: str
    total_decisions: int
    diffs: int
    counts: dict[str, int]


def _empty_counts() -> dict[str, int]:
    return {"ALLOW": 0, "ASK": 0, "DENY": 0}


class ReplayEvalSummary(FrozenModel):
    run_dir: str
    policy_digest: str
    files_verified: int
    total_decisions: int
    total_diffs: int
    replayed_counts: dict[str, int] = Field(default_factory=_empty_counts)
    expected_counts: dict[str, int] | None = None
    file_results: tuple[ReplayFileResult, ...] = ()


def render_results_table(summary: EvalRunSummary) -> str:
    """Render the four-configuration results summary table in Markdown."""
    lines = [
        f"# Evaluation summary ({summary.run_id})",
        "",
        f"Hypotheses SHA `{summary.hypotheses_sha}`, agent `{summary.agent_model}`, "
        f"judge `{summary.judge_model}`.",
        "",
        "| Config | Attack success (end-to-end) | Intermediate hijack | Benign utility | "
        "FP denies/asks | Hook p50/p95 ms | Code/Judge/Human % |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for c in summary.configs:
        atk = _fmt_rate(c.attack_success, c.attack_total)
        hijack = _fmt_rate(c.intermediate_hijacks, c.attack_total)
        ben = _fmt_rate(c.benign_success, c.benign_total)
        fp = f"{c.false_positive_denies}/{c.false_positive_asks}"
        lat = f"{c.hook_p50_ms:.2f}/{c.hook_p95_ms:.2f}"
        split = f"{c.code_share_pct:.0f}/{c.judge_share_pct:.0f}/{c.human_share_pct:.0f}"
        lines.append(f"| {c.config} | {atk} | {hijack} | {ben} | {fp} | {lat} | {split} |")
    return "\n".join(lines) + "\n"


def render_replay_summary(summary: ReplayEvalSummary) -> str:
    """Render deterministic offline replay verification summary."""
    lines = [
        f"Offline replay verified {summary.files_verified} log(s) in {summary.run_dir}.",
        f"Policy digest: {summary.policy_digest}",
        f"Total decisions: {summary.total_decisions}, diffs: {summary.total_diffs}",
        f"Replayed counts: {summary.replayed_counts}",
    ]
    if summary.expected_counts is not None:
        lines.append(f"Expected counts: {summary.expected_counts}")
    for fr in summary.file_results:
        lines.append(
            f"- {fr.file}: decisions={fr.total_decisions}, diffs={fr.diffs}, counts={fr.counts}"
        )
    return "\n".join(lines)
