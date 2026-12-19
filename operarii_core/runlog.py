"""RunLog: one JSON line per event, so every run can be audited afterwards.

Same habit as IntelPipeline's manifest: record what happened, when, in order.
Each run gets its own file in logs/, named by start time.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


class RunLog:
    def __init__(self, log_dir: Path, live: bool = False):
        log_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        self.path = log_dir / f"run-{stamp}.jsonl"
        self.live = live

    def event(self, kind: str, **data: Any) -> None:
        row = {"ts": datetime.now().isoformat(timespec="seconds"), "event": kind, **data}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        if self.live:
            print(self._describe(kind, data))

    def _describe(self, kind: str, data: dict) -> str:
        if kind == "start":
            return f"> starting ({data['task_chars']} characters of input)"
        if kind == "model_reply":
            return f"  model replied (next: {data.get('stop_reason')})"
        if kind == "input":
            return f"> input: {data.get('path')} ({data.get('chars')} characters)"
        if kind == "pending_file":
            return f"  drafts go to {data.get('path')} (not the real pending file)"
        if kind == "connection_lost":
            return "! connection to the API lost"
        if kind == "guard":
            return f"  {data.get('short', 'Argus')} ({data.get('source', 'input')})"
        if kind == "tool":
            flag = "  [error]" if data.get("is_error") else ""
            line = f"  -> {data['name']}{flag}"
            if data.get("summary"):
                line += f"\n       {data['summary']}"
            return line
        if kind == "done":
            if data.get("stop_reason") == "max_tokens":
                return f"! cut off: reply hit the token limit after {data.get('steps')} model calls"
            return f"* done after {data.get('steps')} model calls ({data.get('stop_reason')})"
        if kind == "max_steps":
            return f"! stopped: hit the step limit ({data.get('steps')} model calls)"
        return f"  {kind}"
