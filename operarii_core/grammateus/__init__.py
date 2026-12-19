"""Grammateus (γραμματεύς, "secretary"): drafts build-journal entries from run
logs, for the owner to approve. Formerly named Scribe (renamed 2026-12-03).

    python -m operarii_core.grammateus PROJECT-DIR --since 2026-12-01 --live
"""

from .tools import ListRuns, ReadJournal, ReadRun, WriteJournalDraft

__all__ = ["ListRuns", "ReadJournal", "ReadRun", "WriteJournalDraft"]
