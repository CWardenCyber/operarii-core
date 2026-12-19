"""Argus: the shared input guard. Screens any untrusted text before an agent
reads it. Named for the hundred-eyed watchman of Greek myth."""

from .guard import GuardReport, guard, looks_like_html
from .rules import screen

__all__ = ["GuardReport", "guard", "looks_like_html", "screen"]
