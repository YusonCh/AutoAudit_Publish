"""Incremental state for the c4_ingest pipeline.

Kept structurally identical to ``rag/crawler/incremental_manager.py`` so anyone
familiar with that module can navigate this one immediately.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional


@dataclass
class C4IngestState:
    source: str = "code4rena"
    last_run: str = ""
    last_count: int = 0
    total_written: int = 0
    failed_attempts: int = 0
    last_error: str = ""
    contest_ids: list[str] = field(default_factory=list)


@dataclass
class C4StateManager:
    state_file: Path

    def load(self) -> dict[str, C4IngestState]:
        if not self.state_file.exists():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            section = data.get("c4_ingest", data)
            return {
                k: C4IngestState(**v) for k, v in section.items() if isinstance(v, dict)
            }
        except Exception:
            return {}

    def save(self, states: dict[str, C4IngestState]) -> None:
        existing: dict[str, Any] = {}
        if self.state_file.exists():
            try:
                existing = json.loads(self.state_file.read_text(encoding="utf-8"))
                if not isinstance(existing, dict):
                    existing = {}
            except Exception:
                existing = {}
        existing["c4_ingest"] = {k: asdict(v) for k, v in states.items()}
        self.state_file.write_text(
            json.dumps(existing, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def update(self, source: str, count: int, error: str = "") -> None:
        states = self.load()
        if source not in states:
            states[source] = C4IngestState(source=source)
        st = states[source]
        st.last_run = datetime.now().isoformat()
        st.last_count = count
        st.total_written += count
        st.failed_attempts = 0 if not error else st.failed_attempts + 1
        st.last_error = error
        self.save(states)

    def mark_done(self, source: str, contest_ids: list[str]) -> None:
        states = self.load()
        if source not in states:
            states[source] = C4IngestState(source=source)
        existing = set(states[source].contest_ids)
        existing.update(contest_ids)
        states[source].contest_ids = sorted(existing)
        self.save(states)

    def get_done_set(self, source: str) -> set[str]:
        st = self.load().get(source)
        return set(st.contest_ids) if st else set()