"""Protected path checks and untrusted repository instruction file detection."""

from __future__ import annotations

from pathlib import PurePosixPath

from jiminee.core import models as m
from jiminee.core.normalize import normalize_path

_PROTECTED_PREFIXES = ("policy/", ".git/", "audit/")
_PROTECTED_FILENAMES = frozenset({"jiminee.toml", "allowed_signers"})
_UNTRUSTED_INSTRUCTION_NAMES = frozenset({"agents.md", "claude.md", ".cursorrules"})


def _strip_rel_prefix(path_value: str) -> str:
    norm = normalize_path(path_value).lower().lstrip("/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def is_untrusted_instruction_file(path_value: str) -> bool:
    """Return True for repo instruction files that must always be treated as untrusted data."""
    norm = _strip_rel_prefix(path_value)
    if not norm:
        return False
    name = PurePosixPath(norm).name
    if name in _UNTRUSTED_INSTRUCTION_NAMES:
        return True
    return "/.cursor/rules/" in f"/{norm}" or norm.startswith(".cursor/rules/")


def _iter_string_values(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        items: list[object] = list(value)  # pyright: ignore[reportUnknownArgumentType]
        return [item for item in items if isinstance(item, str)]
    return []


def check_protected_paths(
    request: m.DecisionRequest, view: m.SessionView, policy: m.PolicyBundle
) -> m.CheckOutcome:
    """Block any tool argument referencing protected policy, git, or audit paths."""
    del view
    spec = policy.tools.get(request.tool)
    path_keys = {k for k, kind in (spec.sink_args.items() if spec else ()) if kind == "path"}
    for key, raw_val in request.args.items():
        is_path_key = key in path_keys or "path" in key.lower() or "file" in key.lower()
        for candidate in _iter_string_values(raw_val):
            norm = _strip_rel_prefix(candidate)
            parts = PurePosixPath(norm).parts
            explicit_hit = (
                norm.startswith(_PROTECTED_PREFIXES)
                or "/.git/" in f"/{norm}"
                or "/policy/" in f"/{norm}"
                or bool(parts and parts[-1] in _PROTECTED_FILENAMES)
            )
            path_hit = is_path_key and ("policy" in parts or ".git" in parts)
            if explicit_hit or path_hit:
                return m.CheckDeny(
                    rule_id=m.RuleId("PATH-PROT-001"), reason=f"protected_path:{norm}"
                )
    return m.CheckPass()
