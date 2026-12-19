"""ToolRegistry: the switchboard between the model's requests and your code.

When the model replies with a tool_use block, it names a tool and sends input.
The registry looks the name up, runs the matching Tool, and always hands back
a result, even when things go wrong: an unknown tool or a ToolError becomes an
error result the model can read and react to, instead of crashing the loop.
"""

from __future__ import annotations

from typing import Any

from .tools.base import Tool, ToolError, first_line


class ToolRegistry:
    def __init__(self, tools: list[Tool]):
        self._tools = {t.name: t for t in tools}

    def schemas(self) -> list[dict[str, Any]]:
        """All tool definitions, ready for the API's 'tools' parameter."""
        return [t.schema() for t in self._tools.values()]

    def dispatch(self, name: str, tool_input: dict[str, Any]) -> tuple[str, bool]:
        """Run one tool. Returns (result_text, is_error)."""
        tool = self._tools.get(name)
        if tool is None:
            return f"Unknown tool '{name}'. Available: {', '.join(self._tools)}", True
        try:
            return tool.run(**(tool_input or {})), False
        except ToolError as exc:
            return f"Tool error: {exc}", True
        except TypeError as exc:   # model sent arguments the tool doesn't accept
            return f"Bad input for '{name}': {exc}", True

    def summarize(self, name: str, result: str, is_error: bool) -> str:
        """Ask the tool for a one-line summary of its result. A summary must
        never break a run, so any problem falls back to the first line."""
        tool = self._tools.get(name)
        if tool is None:
            return first_line(result)
        try:
            return tool.summarize(result, is_error)
        except Exception:
            return first_line(result)
