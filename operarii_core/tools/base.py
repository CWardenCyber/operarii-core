"""The Tool base class: the shape every Metaphrastes tool shares.

A tool is two things glued together:
  1. A description the MODEL reads (name, description, input_schema).
     This is how the model knows the tool exists and what to send it.
  2. Python code YOUR program runs (the run() method).
     The model never runs anything itself. It only *asks*; your loop runs it.

Analogy: the schema is the menu, run() is the kitchen. The model orders from
the menu; your code cooks; the plate (the result string) goes back to the model.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class ToolError(Exception):
    """A tool refused or failed. The message is sent back to the model as an
    error result, so it should say plainly what went wrong and what is allowed."""


class Tool(ABC):
    # Subclasses set these three. They are sent to the API exactly as written.
    name: str = ""
    description: str = ""
    input_schema: dict[str, Any] = {"type": "object", "properties": {}}

    def schema(self) -> dict[str, Any]:
        """The tool definition in the format the Anthropic API expects."""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }

    @abstractmethod
    def run(self, **kwargs: Any) -> str:
        """Do the work and return plain text for the model to read.
        Raise ToolError for anything the model should be told it can't do."""

    def summarize(self, result: str, is_error: bool) -> str:
        """One short line for the owner (run log and --live view), not for the model.
        Default: the first line of the result. Tools override this to say
        something more useful, like '5 KNOWN, 4 PENDING, 11 NEW'."""
        return first_line(result)


def first_line(text: str, limit: int = 110) -> str:
    line = (text or "").strip().split("\n", 1)[0].strip()
    return line if len(line) <= limit else line[: limit - 3] + "..."
