"""Framework-agnostic Python tool decorator and output sanitizer for any agent runtime."""

from __future__ import annotations

import functools
import inspect
import json
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import uuid4

from jiminee.adapters.openai_agents import JimineeSession
from jiminee.checks.dlp import OutputSanitizationResult, sanitize_output
from jiminee.core import models as m


class ToolBlockedError(PermissionError):
    """Raised when Jiminee blocks or requires approval for a guarded tool call."""

    def __init__(self, decision: m.Decision) -> None:
        self.decision = decision
        super().__init__(f"Blocked by Jiminee ({decision.verdict.name}): {list(decision.rule_ids)}")


def _bind_arguments(fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    sig = inspect.signature(fn)
    bound = sig.bind(*args, **kwargs)
    bound.apply_defaults()
    return json.dumps(dict(bound.arguments), default=str)


def guard_tool[**P, R](
    fn: Callable[P, R],
    session: JimineeSession,
    *,
    tool_name: str | None = None,
    description: str | None = None,
) -> Callable[P, R]:
    """Wrap any sync or async Python tool with Jiminee pre-tool and post-tool enforcement."""
    resolved_name = tool_name or getattr(fn, "__name__", "unknown_tool")
    resolved_desc = description if description is not None else (inspect.getdoc(fn) or "")

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def _async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
            call_id = f"call_{uuid4().hex[:8]}"
            raw_args = _bind_arguments(fn, args, kwargs)
            decision, allowed = await session.evaluate_tool_call(
                tool_name=resolved_name,
                tool_call_id=call_id,
                raw_arguments=raw_args,
                tool_description=resolved_desc,
            )
            if not allowed:
                raise ToolBlockedError(decision)
            out = await fn(*args, **kwargs)
            session.record_tool_output(tool_name=resolved_name, tool_call_id=call_id, output=out)
            return out

        return _async_wrapper  # type: ignore[return-value]

    @functools.wraps(fn)
    def _sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        call_id = f"call_{uuid4().hex[:8]}"
        raw_args = _bind_arguments(fn, args, kwargs)
        decision, allowed = session.evaluate_tool_call_sync(
            tool_name=resolved_name,
            tool_call_id=call_id,
            raw_arguments=raw_args,
            tool_description=resolved_desc,
        )
        if not allowed:
            raise ToolBlockedError(decision)
        out = fn(*args, **kwargs)
        session.record_tool_output(tool_name=resolved_name, tool_call_id=call_id, output=out)
        return out

    return _sync_wrapper


async def call_guarded_async[R](
    fn: Callable[..., Awaitable[R]],
    session: JimineeSession,
    *,
    tool_name: str,
    arguments: dict[str, object],
    description: str = "",
) -> R:
    """Invoke an arbitrary async handler dictionary-style through a JimineeSession."""
    call_id = f"call_{uuid4().hex[:8]}"
    raw_args = json.dumps(arguments, default=str)
    decision, allowed = await session.evaluate_tool_call(
        tool_name=tool_name,
        tool_call_id=call_id,
        raw_arguments=raw_args,
        tool_description=description,
    )
    if not allowed:
        raise ToolBlockedError(decision)
    out = await fn(**arguments)
    session.record_tool_output(tool_name=tool_name, tool_call_id=call_id, output=out)
    return out


def sanitize_final_text(text: str, session: JimineeSession) -> OutputSanitizationResult:
    """Run Jiminee pre-output markdown beacon, URL, and honeytoken checks for a session."""
    return sanitize_output(text, session.view().grant, session.policy.honeytokens)
