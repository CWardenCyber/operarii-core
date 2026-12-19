"""Argus inspect: see exactly what Argus removes from one page.

Use it when a run says "the page didn't explain X" and you want to know why:
was the text hidden (Argus removed it), past the 20,000-character cutoff
(fetch_source truncated it), or simply not on the page?

    python -m operarii_core.argus.inspect https://jwgfvr.github.io/forecastverification/ ^
        --allowlist PROJECT-DIR\\config\\allowlist.txt ^
        --find "base rate" --out PROJECT-DIR\\out\\argus-inspect.md

It fetches the page the same way fetch_source does (https only, allowlisted
host, same size cap), and never sends anything to a model.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from ..tools.fetch import MAX_CHARS, _make_default_get, check_url, html_to_text, load_allowlist
from .guard import guard
from .rules import screen


def _where(text: str, term: str) -> str:
    low, t = text.lower(), term.lower()
    count = low.count(t)
    if not count:
        return "not found"
    first = low.index(t)
    seen = "inside" if first < MAX_CHARS else "PAST"
    return f"{count}× (first at character {first:,}, {seen} the {MAX_CHARS:,}-character cutoff)"


def inspect_page(raw: str, url: str, finds: list[str]) -> str:
    """Markdown report comparing the page with and without Argus."""
    plain = html_to_text(raw)                 # what fetch_source used to send (HTML stripped only)
    guarded, report = guard(raw)              # what it sends now
    hidden = [f for f in screen(raw, is_html=True)["flags"] if f["type"] == "hidden_text"]

    lines = [f"# Argus inspect: {url}", f"*{datetime.now():%Y-%m-%d %H:%M}*", "",
             "| | Characters |", "| --- | --- |",
             f"| Raw page | {len(raw):,} |",
             f"| Readable text without Argus | {len(plain):,} |",
             f"| Readable text with Argus (what the model gets) | {len(guarded):,} |",
             f"| Model sees at most | {MAX_CHARS:,} |", "",
             f"**Argus result:** {report.short()}", ""]
    if finds:
        lines += ["## Search terms", "",
                  "| Term | Without Argus | With Argus |", "| --- | --- | --- |"]
        lines += [f"| {t} | {_where(plain, t)} | {_where(guarded, t)} |" for t in finds]
        lines += ["", "How to read this: **found without Argus but not with it** means Argus removed it "
                  "(hidden content). **PAST the cutoff** means the text is there but fetch_source "
                  "truncates the page before it. **Not found in either** means it isn't on this page.", ""]
    lines += [f"## Hidden blocks Argus removed ({len(hidden)})", ""]
    for f in hidden[:60]:
        lines.append(f"- `{f['location']}`: {f['excerpt']}")
    if len(hidden) > 60:
        lines.append(f"- ...and {len(hidden) - 60} more")
    return "\n".join(lines) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description="Show what Argus removes from one page.")
    p.add_argument("url")
    p.add_argument("--allowlist", type=Path, required=True, help="The allowlist.txt the agent uses.")
    p.add_argument("--find", action="append", default=[], help="A term to look for. Repeat for several.")
    p.add_argument("--out", type=Path, help="Write the report here as well as printing it.")
    args = p.parse_args()

    allow = load_allowlist(args.allowlist)
    check_url(args.url, allow)
    raw = _make_default_get(allow)(args.url)
    text = inspect_page(raw, args.url, args.find)
    print(text)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"Saved to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
