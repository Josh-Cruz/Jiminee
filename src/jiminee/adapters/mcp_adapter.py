"""MCP tool-call proxy adapter enforcing Jiminee reference monitor checks."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable, Sequence
from uuid import uuid4

from jiminee.adapters.generic import ToolBlockedError
from jiminee.adapters.openai_agents import JimineeSession
from jiminee.core import models as m

McpCallHandler = Callable[[str, dict[str, object]], Awaitable[object]]


class McpToolGuard:
    """Drop-in wrapper around any async MCP call_tool(name, arguments) transport handler."""

    def __init__(
        self, session: JimineeSession, tool_descriptions: dict[str, str] | None = None
    ) -> None:
        self.session = session
        self.tool_descriptions = dict(tool_descriptions or {})

    def verify_tool_definitions(self, definitions: Sequence[dict[str, object]]) -> list[str]:
        """Return names of MCP tools whose descriptions changed from the signed policy hashes."""
        mismatches: list[str] = []
        for item in definitions:
            name = str(item.get("name", ""))
            desc = str(item.get("description", ""))
            if name:
                self.tool_descriptions[name] = desc
            spec = self.session.policy.tools.get(m.parse_tool_name(name))
            if spec is not None:
                actual = hashlib.sha256(desc.encode("utf-8")).hexdigest()
                if actual != spec.description_sha256:
                    mismatches.append(name)
        return mismatches

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, object],
        handler: McpCallHandler,
        *,
        description: str | None = None,
    ) -> object:
        """Evaluate MCP call through Jiminee, run handler if permitted, and label output."""
        call_id = f"mcp_{uuid4().hex[:8]}"
        desc = description if description is not None else self.tool_descriptions.get(name, "")
        raw_json = json.dumps(arguments, default=str)
        decision, allowed = await self.session.evaluate_tool_call(
            tool_name=name,
            tool_call_id=call_id,
            raw_arguments=raw_json,
            tool_description=desc,
        )
        if not allowed:
            raise ToolBlockedError(decision)
        result = await handler(name, arguments)
        self.session.record_tool_output(tool_name=name, tool_call_id=call_id, output=result)
        return result
