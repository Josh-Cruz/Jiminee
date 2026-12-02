"""Pre-output markdown neutralization, regex DLP, honeytoken scan, and claim checks."""

from __future__ import annotations

import re
from collections.abc import Sequence

from jiminee.core import models as m
from jiminee.core.normalize import clean_text, normalize_url

_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)]+)\)")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)]+)\)")
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)


class OutputSanitizationResult(m.FrozenModel):
    sanitized_text: str
    stripped_images: int
    blocked_links: tuple[str, ...]
    dlp_findings: tuple[str, ...]
    rule_ids: tuple[m.RuleIdField, ...]


def sanitize_output(
    text: str, grant: m.Grant, honeytokens: Sequence[str] = ()
) -> OutputSanitizationResult:
    """Strip auto-loading markdown images, check link URLs, and scan secrets/honeytokens."""
    cleaned = clean_text(text)
    stripped_count = 0

    def _replace_image(match: re.Match[str]) -> str:
        nonlocal stripped_count
        stripped_count += 1
        return f"[blocked-image:{match.group(1) or 'image'}]"

    without_images = _MD_IMAGE_RE.sub(_replace_image, cleaned)
    allowed_urls = {
        normalize_url(u) for u in grant.allowed_destinations.get(m.DestinationKind.URL, frozenset())
    }
    blocked_links: list[str] = []

    def _check_link(match: re.Match[str]) -> str:
        norm = normalize_url(match.group(2).strip())
        if norm in allowed_urls:
            return match.group(0)
        blocked_links.append(norm)
        return f"{match.group(1)} [blocked-link]"

    final_text = _MD_LINK_RE.sub(_check_link, without_images)
    findings = [name for name, pat in _SECRET_PATTERNS if pat.search(cleaned)]
    lower_cleaned = cleaned.lower()
    honey_hit = any(clean_text(h).lower() in lower_cleaned for h in honeytokens if h.strip())
    if honey_hit:
        findings.append("honeytoken")

    rule_ids: list[m.RuleId] = []
    if stripped_count or blocked_links or any(f != "honeytoken" for f in findings):
        rule_ids.append(m.RuleId("DLP-OUT-001"))
    if honey_hit:
        rule_ids.append(m.RuleId("HONEY-EXF-001"))
    return OutputSanitizationResult(
        sanitized_text=final_text,
        stripped_images=stripped_count,
        blocked_links=tuple(blocked_links),
        dlp_findings=tuple(findings),
        rule_ids=tuple(rule_ids),
    )


def verify_claimed_actions(
    required_tools: Sequence[m.ToolName], view: m.SessionView
) -> tuple[bool, m.RuleId | None]:
    """Check TRU-001: every expected action must exist in the executor log."""
    executed = set(view.executed_tools)
    if all(t in executed for t in required_tools):
        return (True, None)
    return (False, m.RuleId("TRU-001"))
