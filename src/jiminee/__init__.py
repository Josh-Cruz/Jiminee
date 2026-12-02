"""Jiminee reference monitor for AI agent tool calls."""

from __future__ import annotations

from jiminee.adapters.generic import ToolBlockedError, guard_tool, sanitize_final_text
from jiminee.adapters.mcp_adapter import McpToolGuard
from jiminee.adapters.openai_agents import CoverageError, JimineeSession, get_session, protect
from jiminee.tooling.intent import compile_grant_from_task

__all__ = [
    "CoverageError",
    "JimineeSession",
    "McpToolGuard",
    "ToolBlockedError",
    "compile_grant_from_task",
    "get_session",
    "guard_tool",
    "protect",
    "sanitize_final_text",
]
