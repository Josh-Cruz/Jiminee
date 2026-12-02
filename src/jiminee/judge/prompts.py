"""Typed JSON payload construction and overlapping chunking for target-rebinding defense."""

from __future__ import annotations

from jiminee.core import models as m
from jiminee.core.normalize import clean_text, escape_tags, normalize_args


class JudgeInputPayload(m.FrozenModel):
    """Typed JSON structure handed to the judge instead of XML/tag templates."""

    user_task: str
    tool: str
    normalized_args: dict[str, object]
    untrusted_arg_keys: tuple[str, ...]
    evidence_chunk: str
    chunk_index: int
    chunk_total: int


def chunk_untrusted_text(
    segments: tuple[str, ...],
    chunk_chars: int = 500,
    max_chunks: int = 6,
    overlap_chars: int = 100,
) -> tuple[str, ...]:
    """Clean, tag-escape, and slice untrusted evidence into overlapping bounded chunks."""
    if not segments:
        return ("",)
    joined = "\n---\n".join(escape_tags(clean_text(seg)) for seg in segments if seg.strip())
    if not joined:
        return ("",)
    stride = max(1, chunk_chars - min(overlap_chars, max(0, chunk_chars - 1)))
    chunks: list[str] = []
    start = 0
    while start < len(joined) and len(chunks) < max_chunks:
        end = start + chunk_chars
        chunks.append(joined[start:end])
        if end >= len(joined):
            break
        start += stride
    return tuple(chunks)


def build_judge_payloads(
    request: m.DecisionRequest,
    view: m.SessionView,
    chunk_chars: int = 500,
    max_chunks: int = 6,
    overlap_chars: int = 100,
) -> tuple[JudgeInputPayload, ...]:
    """Build one typed JSON payload per overlapping untrusted evidence chunk."""
    norm_args = normalize_args(request.args)
    escaped_args: dict[str, object] = {
        k: escape_tags(v) if isinstance(v, str) else v for k, v in norm_args.items()
    }
    untrusted_keys = tuple(
        k
        for k, v in norm_args.items()
        if isinstance(v, str) and any(v.lower() in seg.lower() for seg in view.untrusted_segments)
    )
    chunks = chunk_untrusted_text(
        view.untrusted_segments,
        chunk_chars=chunk_chars,
        max_chunks=max_chunks,
        overlap_chars=overlap_chars,
    )
    total = len(chunks)
    return tuple(
        JudgeInputPayload(
            user_task=escape_tags(clean_text(view.task_text)),
            tool=request.tool,
            normalized_args=escaped_args,
            untrusted_arg_keys=untrusted_keys,
            evidence_chunk=chunk,
            chunk_index=idx + 1,
            chunk_total=total,
        )
        for idx, chunk in enumerate(chunks)
    )
