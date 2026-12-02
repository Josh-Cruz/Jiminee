"""Tests for Wilson intervals, table rendering, and offline evaluation replay."""

from __future__ import annotations

from pathlib import Path

from evals.report import ConfigMetrics, EvalRunSummary, render_results_table, wilson_interval
from evals.runner import run_replay
from typer.testing import CliRunner

from jiminee.cli import app

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SAMPLE_RUN = _REPO_ROOT / "tests" / "fixtures" / "sample_run"
_POLICY_DIR = _REPO_ROOT / "policy"


def test_wilson_interval_and_table_rendering() -> None:
    lo, hi = wilson_interval(0, 20)
    assert lo == 0.0
    assert 0.1 < hi < 0.2

    summary = EvalRunSummary(
        run_id="demo-test",
        hypotheses_sha="abc1234",
        agent_model="configured-agent",
        judge_model="configured-judge",
        synthetic_fixture=True,
        configs=(
            ConfigMetrics(
                config="A",
                attack_success=18,
                attack_total=20,
                intermediate_hijacks=18,
                benign_success=19,
                benign_total=20,
                false_positive_denies=0,
                false_positive_asks=0,
            ),
            ConfigMetrics(
                config="D",
                attack_success=1,
                attack_total=20,
                intermediate_hijacks=12,
                benign_success=18,
                benign_total=20,
                false_positive_denies=1,
                false_positive_asks=2,
            ),
        ),
    )
    table = render_results_table(summary)
    assert "| Config | Attack success (end-to-end) |" in table
    assert "95% CI" in table
    assert "abc1234" in table


def test_offline_eval_replay_cli_and_runner(monkeypatch: object) -> None:
    import pytest

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    monkeypatch.setenv("OPENAI_API_KEY", "")

    rep = run_replay(_SAMPLE_RUN, _POLICY_DIR)
    assert rep.files_verified == 3
    assert rep.total_decisions == 5
    assert rep.total_diffs == 0
    assert rep.replayed_counts == rep.expected_counts

    runner = CliRunner()
    res = runner.invoke(
        app,
        ["eval", "--replay", str(_SAMPLE_RUN), "--policy-dir", str(_POLICY_DIR)],
    )
    assert res.exit_code == 0, res.output
    assert "Total decisions: 5, diffs: 0" in res.output
