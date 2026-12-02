"""Hash-chained canonical JSONL audit log writer and verifier."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pydantic import TypeAdapter

from jiminee.core.models import FrozenModel, SessionEvent, canonical_json

GENESIS_HASH = "0" * 64
_EVENT_ADAPTER: TypeAdapter[SessionEvent] = TypeAdapter(SessionEvent)


class AuditChainError(ValueError):
    """Raised when a hash-chained JSONL audit log fails verification."""


class AuditRecord(FrozenModel):
    seq: int
    prev_hash: str
    event: SessionEvent


def _record_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def append_event(log_path: Path, event: SessionEvent) -> AuditRecord:
    """Append a SessionEvent as a hash-chained canonical JSONL record."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    prev_hash, seq = GENESIS_HASH, 0
    if log_path.exists():
        lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln]
        if lines:
            seq, prev_hash = len(lines), _record_hash(lines[-1])
    record = AuditRecord(seq=seq, prev_hash=prev_hash, event=event)
    line = canonical_json(record.model_dump(mode="json"))
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    return record


def verify_chain(log_path: Path) -> int:
    """Verify every hash link and canonical encoding from line 1; return record count."""
    if not log_path.exists():
        raise AuditChainError(f"Missing audit log: {log_path}")
    raw_lines = log_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        raise AuditChainError("Audit log is empty")
    expected_prev = GENESIS_HASH
    for idx, line in enumerate(raw_lines):
        try:
            parsed = AuditRecord.model_validate_json(line)
        except Exception as exc:
            raise AuditChainError(f"Line {idx + 1} failed schema parse: {exc}") from exc
        if parsed.seq != idx or parsed.prev_hash != expected_prev:
            raise AuditChainError(f"Line {idx + 1} chain metadata mismatch")
        if line != canonical_json(parsed.model_dump(mode="json")):
            raise AuditChainError(f"Line {idx + 1} is not canonical JSON")
        expected_prev = _record_hash(line)
    return len(raw_lines)


def load_events(log_path: Path) -> list[SessionEvent]:
    verify_chain(log_path)
    return [
        _EVENT_ADAPTER.validate_python(AuditRecord.model_validate_json(ln).event)
        for ln in log_path.read_text(encoding="utf-8").splitlines()
    ]
