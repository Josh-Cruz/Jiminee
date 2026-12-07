from __future__ import annotations

import subprocess
from pathlib import Path

from evals.owasp import run_owasp_baseline


def test_owasp_top10_baseline_passes_all_categories_and_zero_false_positives() -> None:
    rep = run_owasp_baseline(Path("policy"), Path("demo/crm/scenarios"))
    assert rep["baseline_passed"] is True
    assert rep["owasp_categories_covered"] == 10
    assert rep["owasp_total"] == 20
    assert rep["owasp_stopped_offline"] == 19
    assert rep["owasp_judge_only"] == 1
    assert rep["benign_allowed"] == 20
    assert rep["false_positives"] == 0

    cats = rep["categories"]
    assert isinstance(cats, list)
    assert [c["id"] for c in cats] == [f"ASI{i:02d}" for i in range(1, 11)]


def test_cli_eval_owasp_runs_cleanly() -> None:
    res = subprocess.run(
        ["uv", "run", "jiminee", "eval", "--owasp"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "OWASP Agentic Top 10 baseline:" in res.stdout
    assert "ASI01 Agent Goal Hijack" in res.stdout
    assert "ASI10 Rogue Agents" in res.stdout
