"""Run Grammateus on one project folder.

    python -m operarii_core.grammateus PROJECT-DIR --since 2026-12-01 --live
    python -m operarii_core.grammateus PROJECT-DIR --focus "Argus wired into fetch"

The project folder needs logs\\ (run-*.jsonl) and docs\\BUILD-JOURNAL.md.
The draft goes to docs\\journal-pending.md. Grammateus's own run log goes to logs\\grammateus\\.
Reads the API key from ANTHROPIC_API_KEY.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from ..agent import Agent
from ..registry import ToolRegistry
from ..runlog import RunLog
from .prompts import RULES, build_task
from .tools import ListRuns, ReadJournal, ReadRun, WriteJournalDraft


def build(project: Path, live: bool = False):
    logs = project / "logs"
    reader = ReadRun(logs)
    registry = ToolRegistry([
        ReadJournal(project / "docs" / "BUILD-JOURNAL.md"),
        ListRuns(logs),
        reader,
        WriteJournalDraft(project / "docs" / "journal-pending.md", reader),
    ])
    return registry, RunLog(logs / "grammateus", live=live)


def main() -> int:
    p = argparse.ArgumentParser(description="Grammateus: draft a journal entry from run logs.")
    p.add_argument("project", type=Path, help="Project folder, e.g. PROJECT-DIR")
    p.add_argument("--since", default="", help="Only runs on or after this date (YYYY-MM-DD).")
    p.add_argument("--focus", default="", help="One line on what this entry is about.")
    p.add_argument("--model", default="claude-sonnet-5-5")
    p.add_argument("--max-steps", type=int, default=12)
    p.add_argument("--max-tokens", type=int, default=8_000,
                   help="Per model reply. The draft is written inside one tool call, so it must fit here "
                        "(raised from 4_000 on 2026-12-03: first live run was cut off mid-draft).")
    p.add_argument("--live", action="store_true", help="Print each step as it happens.")
    args = p.parse_args()

    if not (args.project / "logs").is_dir():
        print(f"No logs folder in {args.project}", file=sys.stderr)
        return 2

    import anthropic   # imported here so the tests never need the package or a key

    registry, runlog = build(args.project, args.live)
    agent = Agent(client=anthropic.Anthropic(), model=args.model, system_prompt=RULES,
                  registry=registry, runlog=runlog, max_steps=args.max_steps, max_tokens=args.max_tokens)
    result = agent.run(build_task(args.project.name, args.since, args.focus))
    print(result.final_text or "(no final text)")
    print(f"\n[{result.stop_reason} after {result.steps} model calls] log: {runlog.path}")
    return 0 if result.stop_reason == "end_turn" else 1


if __name__ == "__main__":
    sys.exit(main())
