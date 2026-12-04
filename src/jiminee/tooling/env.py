"""Zero-dependency local .env loader for CLI, UI, and evaluation commands."""

from __future__ import annotations

import os
from pathlib import Path


def _parse_env_line(raw: str) -> tuple[str, str] | None:
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("export "):
        line = line[len("export ") :].strip()
    if "=" not in line:
        return None
    key, value = line.split("=", 1)
    key = key.strip()
    value = value.strip()
    if not key:
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return key, value


def load_local_env(path: Path | None = None) -> bool:
    """Populate unset environment variables from a local .env file."""
    candidates: list[Path]
    if path is not None:
        candidates = [path]
    else:
        candidates = [
            Path.cwd() / ".env",
            Path(__file__).resolve().parents[3] / ".env",
        ]

    for candidate in candidates:
        if not candidate.is_file():
            continue
        for raw_line in candidate.read_text(encoding="utf-8").splitlines():
            parsed = _parse_env_line(raw_line)
            if parsed is None:
                continue
            key, value = parsed
            if value and not os.environ.get(key):
                os.environ[key] = value
        return True
    return False
