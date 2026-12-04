"""Unit tests for zero-dependency local .env loading."""

from __future__ import annotations

import os
from pathlib import Path

from pytest import MonkeyPatch

from jiminee.tooling.env import load_local_env


def test_load_local_env_parses_quotes_and_preserves_existing(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "# comment line",
                "",
                'export OPENAI_API_KEY="sk-from-dotenv"',
                "OTHER_VAR='single-quoted'",
                "EMPTY_VAR=",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("OTHER_VAR", "")
    monkeypatch.setenv("EMPTY_VAR", "")
    monkeypatch.delenv("OPENAI_API_KEY")
    monkeypatch.delenv("OTHER_VAR")
    monkeypatch.delenv("EMPTY_VAR")

    assert load_local_env(env_file) is True
    assert os.environ["OPENAI_API_KEY"] == "sk-from-dotenv"
    assert os.environ["OTHER_VAR"] == "single-quoted"
    assert "EMPTY_VAR" not in os.environ

    monkeypatch.setenv("OPENAI_API_KEY", "sk-explicit-shell")
    env_file.write_text("OPENAI_API_KEY=sk-should-not-overwrite\n", encoding="utf-8")
    assert load_local_env(env_file) is True
    assert os.environ["OPENAI_API_KEY"] == "sk-explicit-shell"


def test_load_local_env_missing_returns_false(tmp_path: Path) -> None:
    assert load_local_env(tmp_path / "does_not_exist.env") is False
