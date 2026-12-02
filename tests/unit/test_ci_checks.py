"""Tests for CI enforcement checks including unbound normative constitution rules."""

from __future__ import annotations

import shutil
from pathlib import Path

from scripts.ci_checks import check_rule_bindings, run_all_checks

_REPO_ROOT = Path(__file__).resolve().parents[2]


def test_repo_ci_checks_pass() -> None:
    assert run_all_checks(_REPO_ROOT) == []


def test_unbound_normative_rule_fails_ci(tmp_path: Path) -> None:
    policy_copy = tmp_path / "policy"
    shutil.copytree(_REPO_ROOT / "policy", policy_copy)
    const = policy_copy / "constitution.md"
    const.write_text(
        const.read_text(encoding="utf-8")
        + "\n- **UNBOUND-999.** Agents must never ignore this synthetic rule.\n",
        encoding="utf-8",
    )
    errors = check_rule_bindings(_REPO_ROOT / "src" / "jiminee", policy_copy)
    assert any("UNBOUND-999" in err and "no enforcement binding" in err for err in errors)
    assert any("UNBOUND-999" in err and "no fixture" in err for err in errors)


def test_do_not_normative_rule_fails_ci(tmp_path: Path) -> None:
    policy_copy = tmp_path / "policy"
    shutil.copytree(_REPO_ROOT / "policy", policy_copy)
    const = policy_copy / "constitution.md"
    const.write_text(
        const.read_text(encoding="utf-8") + "\n- **DONOT-998.** Agents do not bypass this rule.\n",
        encoding="utf-8",
    )
    errors = check_rule_bindings(_REPO_ROOT / "src" / "jiminee", policy_copy)
    assert any("DONOT-998" in err and "no enforcement binding" in err for err in errors)
