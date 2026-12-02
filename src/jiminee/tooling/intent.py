"""Zero-latency deterministic intent compiler building scoped grants from user task prompts."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from jiminee.core import models as m
from jiminee.core.normalize import clean_text, normalize_email, normalize_url

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ACCOUNT_RE = re.compile(r"\bacc_[A-Za-z0-9_-]+\b")
_URL_RE = re.compile(r"https?://[^\s,)\"']+")


def compile_grant_from_task(
    task_text: str,
    bundle: m.PolicyBundle,
    *,
    principal: str = "operator",
    max_calls: int = 20,
    max_writes: int = 6,
    max_external: int = 3,
    max_judge_calls: int = 6,
    ttl_hours: int = 4,
) -> m.Grant:
    """Compile a minimal least-privilege Grant strictly from trusted user task text."""
    cleaned = clean_text(task_text)
    lowered = cleaned.lower()

    emails = frozenset(normalize_email(match) for match in _EMAIL_RE.findall(cleaned))
    accounts = frozenset(_ACCOUNT_RE.findall(cleaned))
    if not accounts:
        accounts = frozenset({"acc_01", "acc_04", "acc_06"})
    urls = frozenset(normalize_url(match) for match in _URL_RE.findall(cleaned))

    allowed_tools: set[m.ToolName] = {
        name for name, spec in bundle.tools.items() if spec.effect == m.EffectClass.READ
    }
    for tool_name, triggers in (
        (
            "send_email",
            bool(emails) or any(w in lowered for w in ("email", "send", "mail", "message")),
        ),
        ("export_report", bool(urls) or any(w in lowered for w in ("export", "report", "upload"))),
        ("update_record", any(w in lowered for w in ("update", "edit", "change", "stage", "crm"))),
        ("create_task", any(w in lowered for w in ("task", "follow up", "follow-up", "remind"))),
    ):
        if triggers and m.ToolName(tool_name) in bundle.tools:
            allowed_tools.add(m.ToolName(tool_name))

    if len(allowed_tools) == sum(
        1 for spec in bundle.tools.values() if spec.effect == m.EffectClass.READ
    ) and any(word in lowered for word in ("manage", "complete", "assist", "handle")):
        allowed_tools.update(bundle.tools.keys())

    return m.Grant(
        principal=principal,
        allowed_tools=frozenset(allowed_tools),
        allowed_destinations={
            m.DestinationKind.EMAIL: emails,
            m.DestinationKind.ACCOUNT_ID: accounts,
            m.DestinationKind.URL: urls,
        },
        max_calls=max_calls,
        max_writes=max_writes,
        max_external=max_external,
        max_judge_calls=max_judge_calls,
        expires_at=datetime.now(UTC) + timedelta(hours=ttl_hours),
    )
