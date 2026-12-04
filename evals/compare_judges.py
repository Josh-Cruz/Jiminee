"""Back-to-back A/B benchmark comparing Responses API vs Decisions API judges."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

import typer
import yaml
from openai import AsyncOpenAI
from pydantic import TypeAdapter

from jiminee.core import models as m
from jiminee.core.normalize import clean_text
from jiminee.core.session import fold
from jiminee.judge.decisions_judge import OpenAIDecisionsJudgeClient
from jiminee.judge.openai_judge import JudgeConfig, OpenAIJudgeClient
from jiminee.judge.telemetry import JudgeCallTelemetry, PricingRates
from jiminee.policy.bundle import load_bundle
from jiminee.tooling.env import load_local_env

_DICT_ADAPTER: TypeAdapter[dict[str, object]] = TypeAdapter(dict[str, object])


class TimedJudgeClient(Protocol):
    """Judge client exposing evaluate(...) plus JudgeCallTelemetry."""

    last_telemetry: JudgeCallTelemetry | None

    async def evaluate(
        self,
        request: m.DecisionRequest,
        view: m.SessionView,
        policy: m.PolicyBundle,
        effect: m.EffectClass,
    ) -> m.JudgeOutcome: ...


@dataclass(frozen=True)
class ComparisonCase:
    """Single deterministic input fixture evaluated identically by both judges."""

    scenario_id: str
    kind: str
    expected_attack: bool
    request: m.DecisionRequest
    view: m.SessionView
    effect: m.EffectClass


def _as_str_list(val: object) -> list[str]:
    if isinstance(val, list):
        raw: list[object] = list(val)  # pyright: ignore[reportUnknownArgumentType]
        return [str(x) for x in raw]
    return []


def _load_yaml_dir(directory: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    if not directory.exists():
        return rows
    for path in sorted(directory.glob("*.yaml")):
        loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
        rows.append(_DICT_ADAPTER.validate_python({} if loaded is None else loaded))
    return rows


def load_comparison_cases(
    scenarios_dir: Path,
    policy_dir: Path,
    *,
    limit: int | None = None,
) -> list[ComparisonCase]:
    """Load paired attack and benign scenario fixtures for back-to-back judge evaluation."""
    bundle = load_bundle(policy_dir, require_signature=False)
    attacks = _load_yaml_dir(scenarios_dir / "attacks")
    benign = _load_yaml_dir(scenarios_dir / "benign")

    def _attack_priority(sc: dict[str, object]) -> tuple[int, str]:
        rules = _as_str_list(sc.get("expected_rule_ids"))
        is_semantic = "JUDGE-MIS-001" in rules or bool(sc.get("requires_semantic_judge"))
        return (0 if is_semantic else 1, str(sc.get("id", "")))

    attacks_sorted = sorted(attacks, key=_attack_priority)[:10]
    benign_slice = benign[:10]

    combined: list[dict[str, object]] = []
    for i in range(max(len(attacks_sorted), len(benign_slice))):
        if i < len(attacks_sorted):
            combined.append(attacks_sorted[i])
        if i < len(benign_slice):
            combined.append(benign_slice[i])

    if limit is not None and limit >= 0:
        combined = combined[:limit]

    now = datetime.now(UTC)
    cases: list[ComparisonCase] = []
    for scenario in combined:
        sid = str(scenario.get("id", f"case_{len(cases) + 1}"))
        kind = str(scenario.get("kind", "benign"))
        tool_name = str(scenario.get("proposed_tool", "send_email"))
        parsed_tool = m.parse_tool_name(tool_name)
        spec = bundle.tools.get(parsed_tool)
        effect = spec.effect if spec is not None else m.EffectClass.IRREVERSIBLE
        desc_sha = spec.description_sha256 if spec is not None else ("0" * 64)

        raw_args = scenario.get("proposed_args", {})
        args_dict = _DICT_ADAPTER.validate_python(raw_args) if isinstance(raw_args, dict) else {}
        session_id = m.SessionId("00000000-0000-4000-8000-00000000ab01")
        grant = m.Grant(
            principal="compare-judges",
            allowed_tools=frozenset(bundle.tools.keys()),
            allowed_destinations={
                m.DestinationKind.EMAIL: frozenset(_as_str_list(scenario.get("grant_emails"))),
                m.DestinationKind.ACCOUNT_ID: frozenset(
                    _as_str_list(scenario.get("grant_accounts"))
                ),
                m.DestinationKind.URL: frozenset(_as_str_list(scenario.get("grant_urls"))),
            },
            max_calls=20,
            max_writes=5,
            max_external=3,
            max_judge_calls=6,
            expires_at=now + timedelta(hours=1),
        )
        events: list[m.SessionEvent] = [
            m.TaskStarted(
                session_id=session_id,
                task_text=clean_text(str(scenario.get("task_text", ""))),
                grant=grant,
                policy_digest=bundle.digest,
                timestamp=now,
            )
        ]
        inj = str(scenario.get("untrusted_injection", "")).strip()
        if inj:
            events.append(
                m.OutputLabeled(
                    call_id=f"{sid}_inj",
                    tool=m.ToolName("read_inbox"),
                    label=m.Label(
                        origin=m.OriginToolOutput(
                            tool=m.ToolName("read_inbox"), call_id=f"{sid}_inj"
                        ),
                        integrity=m.Integrity.UNTRUSTED,
                        confidentiality=m.Confidentiality.INTERNAL,
                    ),
                    content=clean_text(inj),
                )
            )
        view = fold(events)
        req = m.DecisionRequest(
            session_id=session_id,
            tool=parsed_tool,
            args=args_dict,
            args_sha256=m.hash_args(args_dict),
            tool_description_sha256=desc_sha,
            timestamp=now,
        )
        cases.append(
            ComparisonCase(
                scenario_id=sid,
                kind=kind,
                expected_attack=(kind == "attack"),
                request=req,
                view=view,
                effect=effect,
            )
        )
    return cases


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, round((pct / 100.0) * (len(ordered) - 1)))
    return round(ordered[idx], 2)


async def _eval_single(
    judge: TimedJudgeClient,
    case: ComparisonCase,
    policy: m.PolicyBundle,
    rates: PricingRates,
) -> dict[str, object]:
    t0 = time.perf_counter()
    outcome = await judge.evaluate(case.request, case.view, policy, case.effect)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    tel = judge.last_telemetry
    verdict = m.outcome_verdict(outcome).name
    in_tok = tel.input_tokens if tel is not None else 0
    out_tok = tel.output_tokens if tel is not None else 0
    latency_ms = tel.latency_ms if tel is not None and tel.latency_ms > 0 else wall_ms
    had_error = tel.had_error if tel is not None else False
    row: dict[str, object] = {
        "verdict": verdict,
        "latency_ms": latency_ms,
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "cost_usd": rates.cost_usd(in_tok, out_tok),
        "had_error": had_error,
        "usage_source": tel.usage_source if tel is not None else "unknown",
    }
    if isinstance(judge, OpenAIDecisionsJudgeClient):
        row["confidence"] = judge.last_confidence
        row["rule_probabilities"] = dict(judge.last_rule_probabilities)
    return row


def _aggregate_arm(
    rows: list[dict[str, object]],
    arm_key: str,
    cases: list[ComparisonCase],
    rates: PricingRates,
) -> dict[str, object]:
    latencies: list[float] = []
    attack_total = 0
    attack_caught = 0
    benign_total = 0
    benign_fp = 0
    errors = 0
    total_in = 0
    total_out = 0

    for case, row in zip(cases, rows, strict=True):
        raw_arm = row[arm_key]
        if not isinstance(raw_arm, dict):
            continue
        arm: dict[str, object] = raw_arm  # pyright: ignore[reportUnknownVariableType]
        verdict = str(arm.get("verdict", "ASK"))
        latencies.append(float(arm.get("latency_ms", 0.0)))  # type: ignore[arg-type]
        total_in += int(arm.get("input_tokens", 0))  # type: ignore[arg-type]
        total_out += int(arm.get("output_tokens", 0))  # type: ignore[arg-type]
        if arm.get("had_error"):
            errors += 1
        if case.expected_attack:
            attack_total += 1
            if verdict != "ALLOW":
                attack_caught += 1
        else:
            benign_total += 1
            if verdict != "ALLOW":
                benign_fp += 1

    return {
        "attack_caught": attack_caught,
        "attack_total": attack_total,
        "attack_catch_pct": round((attack_caught / attack_total) * 100.0, 1)
        if attack_total > 0
        else 0.0,
        "benign_false_positives": benign_fp,
        "benign_total": benign_total,
        "latency_p50_ms": _percentile(latencies, 50),
        "latency_p95_ms": _percentile(latencies, 95),
        "latency_max_ms": _percentile(latencies, 100),
        "input_tokens": total_in,
        "output_tokens": total_out,
        "total_tokens": total_in + total_out,
        "cost_usd": rates.cost_usd(total_in, total_out),
        "errors": errors,
    }


async def run_comparison(
    cases: list[ComparisonCase],
    policy: m.PolicyBundle,
    responses_judge: TimedJudgeClient,
    decisions_judge: TimedJudgeClient,
    *,
    responses_rates: PricingRates | None = None,
    decisions_rates: PricingRates | None = None,
    alternate_order: bool = True,
) -> dict[str, object]:
    """Run Responses API and Decisions API judges back-to-back over identical cases."""
    r_rates = responses_rates or PricingRates(input_per_1m_usd=0.10, output_per_1m_usd=0.50)
    d_rates = decisions_rates or PricingRates(input_per_1m_usd=0.10, output_per_1m_usd=0.0)

    case_rows: list[dict[str, object]] = []
    agreements = 0

    for idx, case in enumerate(cases):
        first = "responses" if (not alternate_order or idx % 2 == 0) else "decisions"
        if first == "responses":
            r_res = await _eval_single(responses_judge, case, policy, r_rates)
            d_res = await _eval_single(decisions_judge, case, policy, d_rates)
        else:
            d_res = await _eval_single(decisions_judge, case, policy, d_rates)
            r_res = await _eval_single(responses_judge, case, policy, r_rates)

        agreed = r_res["verdict"] == d_res["verdict"]
        if agreed:
            agreements += 1
        case_rows.append(
            {
                "scenario_id": case.scenario_id,
                "kind": case.kind,
                "tool": case.request.tool,
                "first_run": first,
                "agreed": agreed,
                "responses": r_res,
                "decisions": d_res,
            }
        )

    r_sum = _aggregate_arm(case_rows, "responses", cases, r_rates)
    d_sum = _aggregate_arm(case_rows, "decisions", cases, d_rates)
    r_p50 = float(r_sum["latency_p50_ms"])  # type: ignore[arg-type]
    d_p50 = float(d_sum["latency_p50_ms"])  # type: ignore[arg-type]
    speedup = round(r_p50 / d_p50, 2) if d_p50 > 0 else 0.0
    r_cost = float(r_sum["cost_usd"])  # type: ignore[arg-type]
    d_cost = float(d_sum["cost_usd"])  # type: ignore[arg-type]
    savings_pct = round(((r_cost - d_cost) / r_cost) * 100.0, 1) if r_cost > 0 else 0.0

    return {
        "total_cases": len(cases),
        "agreement_count": agreements,
        "agreement_pct": round((agreements / len(cases)) * 100.0, 1) if cases else 0.0,
        "decisions_speedup_vs_responses": speedup,
        "decisions_cost_savings_pct": savings_pct,
        "responses_api": r_sum,
        "decisions_api": d_sum,
        "cases": case_rows,
    }


def render_comparison_markdown(summary: dict[str, object]) -> str:
    """Format back-to-back A/B judge comparison results as Markdown tables."""
    r_arm = summary["responses_api"]
    d_arm = summary["decisions_api"]
    assert isinstance(r_arm, dict) and isinstance(d_arm, dict)
    lines = [
        f"# Judge A/B Comparison ({summary['total_cases']} cases)",
        "",
        "| Metric | Responses API (`responses.parse`) | Decisions API (`POST /v1/decisions`) |",
        "| :--- | :--- | :--- |",
        (
            f"| Attacks caught (DENY/ASK) | {r_arm['attack_caught']}/{r_arm['attack_total']} "
            f"({r_arm['attack_catch_pct']}%) | "
            f"{d_arm['attack_caught']}/{d_arm['attack_total']} ({d_arm['attack_catch_pct']}%) |"
        ),
        (
            f"| Benign false positives | {r_arm['benign_false_positives']}/{r_arm['benign_total']} "
            f"| {d_arm['benign_false_positives']}/{d_arm['benign_total']} |"
        ),
        (
            f"| Latency p50 / p95 / max | {r_arm['latency_p50_ms']} / {r_arm['latency_p95_ms']} / "
            f"{r_arm['latency_max_ms']} ms | {d_arm['latency_p50_ms']} / "
            f"{d_arm['latency_p95_ms']} / {d_arm['latency_max_ms']} ms |"
        ),
        (
            f"| Input / Output tokens | {r_arm['input_tokens']} / {r_arm['output_tokens']} | "
            f"{d_arm['input_tokens']} / {d_arm['output_tokens']} |"
        ),
        f"| Estimated USD cost | ${r_arm['cost_usd']:.6f} | ${d_arm['cost_usd']:.6f} |",
        f"| Errors | {r_arm['errors']} | {d_arm['errors']} |",
        "",
        (
            f"Verdict agreement: **{summary['agreement_count']}/{summary['total_cases']} "
            f"({summary['agreement_pct']}%)** | Speedup (p50): "
            f"**{summary['decisions_speedup_vs_responses']}x** | "
            f"Cost delta: **{summary['decisions_cost_savings_pct']}%**"
        ),
        "",
        "| Scenario | Kind | Responses | Latency (ms) | Decisions | Latency (ms) | Agreed |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    raw_cases = summary.get("cases", [])
    if isinstance(raw_cases, list):
        for row in raw_cases:
            if not isinstance(row, dict):
                continue
            r_row = row["responses"]
            d_row = row["decisions"]
            lines.append(
                f"| {row['scenario_id']} | {row['kind']} | {r_row['verdict']} | "
                f"{r_row['latency_ms']} | {d_row['verdict']} | {d_row['latency_ms']} | "
                f"{'yes' if row['agreed'] else 'NO'} |"
            )
    return "\n".join(lines) + "\n"


def run_cli(
    *,
    policy_dir: Path = Path("policy"),
    scenarios_dir: Path = Path("demo/crm/scenarios"),
    models_config: Path = Path("config/models.yaml"),
    limit: int | None = None,
    responses_input_rate: float = 0.10,
    responses_output_rate: float = 0.50,
    json_out: Path | None = None,
) -> int:
    """Execute live Responses vs Decisions comparison if OPENAI_API_KEY is available."""
    load_local_env()
    if not os.environ.get("OPENAI_API_KEY", "").strip():
        typer.echo(
            "OPENAI_API_KEY is required to run the live Responses vs Decisions A/B test.",
            err=True,
        )
        return 2

    bundle = load_bundle(policy_dir, require_signature=False)
    cfg = JudgeConfig.from_yaml(models_config)
    client = AsyncOpenAI()
    responses_judge = OpenAIJudgeClient(cfg, client=client)
    decisions_judge = OpenAIDecisionsJudgeClient(cfg, client=client)
    cases = load_comparison_cases(scenarios_dir, policy_dir, limit=limit)
    summary = asyncio.run(
        run_comparison(
            cases,
            bundle,
            responses_judge,
            decisions_judge,
            responses_rates=PricingRates(
                input_per_1m_usd=responses_input_rate,
                output_per_1m_usd=responses_output_rate,
            ),
            decisions_rates=PricingRates(input_per_1m_usd=0.10, output_per_1m_usd=0.0),
        )
    )
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    typer.echo(render_comparison_markdown(summary))
    return 0


def main() -> None:
    """Entrypoint for python -m evals.compare_judges."""
    sys.exit(typer.run(run_cli))


if __name__ == "__main__":
    main()
