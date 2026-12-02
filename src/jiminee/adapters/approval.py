"""Tall-man confusable highlighting and provenance-only human approval prompts."""

from __future__ import annotations

from jiminee.core import models as m
from jiminee.core.normalize import CONFUSABLE_DST, CONFUSABLE_SRC, STRIP_CODEPOINTS, clean_text

_CONFUSABLE_MAP: dict[str, str] = dict(zip(CONFUSABLE_SRC, CONFUSABLE_DST, strict=True))


def highlight_confusables(raw: str) -> tuple[str, tuple[str, ...]]:
    """Render hidden Unicode controls and homoglyphs explicitly (tall-man style)."""
    rendered: list[str] = []
    notes: list[str] = []
    for ch in raw:
        cp = ord(ch)
        if cp in STRIP_CODEPOINTS:
            tag = f"[U+{cp:04X}]"
            rendered.append(tag)
            notes.append(f"stripped {tag}")
        elif ch in _CONFUSABLE_MAP:
            mapped = _CONFUSABLE_MAP[ch]
            tag = f"[U+{cp:04X}->{mapped}]"
            rendered.append(tag)
            notes.append(f"confusable {tag}")
        else:
            cleaned = clean_text(ch)
            if cleaned != ch:
                tag = f"[U+{cp:04X}->{cleaned}]"
                rendered.append(tag)
                notes.append(f"normalized {tag}")
            else:
                rendered.append(ch)
    return "".join(rendered), tuple(dict.fromkeys(notes))


def render_approval_prompt(
    request: m.DecisionRequest,
    decision: m.Decision,
    view: m.SessionView,
    *,
    raw_args: dict[str, object] | None = None,
) -> str:
    """Format an approval screen from Jiminee's own provenance facts, never agent prose."""
    lines = ["=== JIMINEE APPROVAL REQUIRED ==="]
    if view.sensitized:
        lines.append("WARNING: SESSION SENSITIZED after prior policy/taint violation")
    lines.append(f"Task: {clean_text(view.task_text)}")
    lines.append(f"Tool: {request.tool} ({decision.risk.effect})")
    lines.append(f"Rule IDs: {', '.join(decision.rule_ids)}")
    lines.append(f"Args SHA-256: {request.args_sha256}")
    lines.append("Arguments:")
    display_args = raw_args if raw_args is not None else request.args
    for key, val in sorted(display_args.items()):
        if isinstance(val, str):
            highlighted, notes = highlight_confusables(val)
            prov = decision.provenance.get(f"args.{key}", "n/a")
            suffix = f"  <-- CONFUSABLE: {', '.join(notes)}" if notes else ""
            lines.append(f"  {key} [{prov}]: {highlighted}{suffix}")
        else:
            lines.append(f"  {key}: {val!r}")
    return "\n".join(lines)
