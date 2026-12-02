"""Tests for startup coverage refusal on hosted tools and agent handoffs."""

from __future__ import annotations

from pathlib import Path

import pytest
from agents import Agent, WebSearchTool

from jiminee import CoverageError, protect

_POLICY_DIR = Path(__file__).resolve().parents[2] / "policy"


def test_protect_refuses_hosted_web_search_tool() -> None:
    agent = Agent(name="hosted", tools=[WebSearchTool()])
    with pytest.raises(CoverageError, match="Unmediated hosted tool"):
        protect(agent, _POLICY_DIR)


def test_protect_refuses_agent_handoffs() -> None:
    sub = Agent(name="sub-agent")
    parent = Agent(name="parent", handoffs=[sub])
    with pytest.raises(CoverageError, match="handoffs"):
        protect(parent, _POLICY_DIR)
