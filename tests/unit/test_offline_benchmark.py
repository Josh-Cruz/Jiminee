from __future__ import annotations

import subprocess
from pathlib import Path

from evals.runner import run_offline_benchmark


def test_offline_benchmark_runs_all_40_scenarios_with_zero_false_positives() -> None:
    rep = run_offline_benchmark(Path("policy"), Path("demo/crm/scenarios"))
    assert rep["attack_total"] == 20
    assert rep["benign_total"] == 20
    assert rep["benign_allowed"] == 20
    assert rep["false_positives"] == 0
    assert int(rep["attack_blocked"]) >= 17  # type: ignore[call-overload]
    assert float(rep["latency_p50_ms"]) >= 0.0  # type: ignore[arg-type]
    assert float(rep["latency_p95_ms"]) >= 0.0  # type: ignore[arg-type]
    cost = rep["cost_summary"]
    assert isinstance(cost, dict)
    assert cost["with_jiminee_usd"] == 0.0
    assert float(cost["without_jiminee_usd"]) > 0.0


def test_cli_eval_offline_runs_cleanly() -> None:
    res = subprocess.run(
        ["uv", "run", "jiminee", "eval", "--offline"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Offline 40-scenario benchmark:" in res.stdout
    assert "benign allowed 20/20 (100.0%, 0 false positives)" in res.stdout
