"""Materialise fetched ContestRecord objects into the on-disk knowdit layout.

Output
------
    <root>/
        audits/<id>.json         # contest metadata
        contracts/<id>/<file>.sol   # mirrors Web3Bugs naming
        reports/<id>.md          # one consolidated markdown report

The report.md layout mimics what ``knowdit-project`` parses in c4.rs:

    # <Title>
    ## <Subheading>
    ### [H-01] Title
    **Severity:** High
    ...markdown body...
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .schema import (
    C4_AUDITS_SUBDIR,
    C4_AUDIT_FILENAME_SUFFIX,
    C4_CONTRACTS_SUBDIR,
    C4_REPORT_FILENAME,
    C4_REPORTS_SUBDIR,
    ContestRecord,
)

logger = logging.getLogger(__name__)


class C4Aggregator:
    """Write a ContestRecord to disk in the knowdit-ready layout."""

    def __init__(self, root: Path, overwrite: bool = False):
        self.root = Path(root)
        self.overwrite = overwrite
        for sub in (C4_AUDITS_SUBDIR, C4_CONTRACTS_SUBDIR, C4_REPORTS_SUBDIR):
            (self.root / sub).mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    # Public API                                                          #
    # ------------------------------------------------------------------ #
    def write(self, record: ContestRecord) -> dict[str, Any]:
        """Persist one ContestRecord. Returns a stats dict for the CLI summary."""
        audit_path = self._audit_path(record.contest_id)
        contracts_dir = self._contracts_dir(record.contest_id)
        report_path = self._report_path(record.contest_id)

        stats = {
            "contest_id": record.contest_id,
            "audit_path": str(audit_path),
            "contracts_dir": str(contracts_dir),
            "report_path": str(report_path),
            "n_contracts": 0,
            "n_findings": 0,
            "skipped": False,
        }

        if (
            not self.overwrite
            and audit_path.exists()
            and report_path.exists()
            and contracts_dir.exists()
        ):
            stats["skipped"] = True
            return stats

        # 1) contracts/<id>/<file>.sol
        for sol in record.contracts:
            out = contracts_dir / sol["path"]
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(sol["content"], encoding="utf-8")
            stats["n_contracts"] += 1

        # 2) reports/<id>.md
        report_path.write_text(self._render_report(record), encoding="utf-8")
        stats["n_findings"] = len(record.findings)

        # 3) audits/<id>.json
        audit_path.write_text(
            json.dumps(self._render_audit(record), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return stats

    # ------------------------------------------------------------------ #
    # Path helpers                                                        #
    # ------------------------------------------------------------------ #
    def _audit_path(self, cid: str) -> Path:
        return self.root / C4_AUDITS_SUBDIR / f"{cid}{C4_AUDIT_FILENAME_SUFFIX}"

    def _contracts_dir(self, cid: str) -> Path:
        return self.root / C4_CONTRACTS_SUBDIR / cid

    def _report_path(self, cid: str) -> Path:
        return self.root / C4_REPORTS_SUBDIR / f"{cid}.md"

    # ------------------------------------------------------------------ #
    # Rendering                                                           #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _render_audit(record: ContestRecord) -> dict[str, Any]:
        """Contest metadata - shape aligned with ``knowdit-project::c4.rs``.

        We add a few extra fields (``source``, ``league``) that knowdit happily
        ignores but help our own bookkeeping.
        """
        return {
            "id": record.contest_id,
            "title": record.title or record.contest_id,
            "sponsor": record.sponsor,
            "league": record.league,
            "repo": record.repo_url,
            "findings_repo": record.findings_repo,
            "start_time": record.start_time,
            "end_time": record.end_time,
            "prize_pool": record.prize_pool,
            "source": record.source,
            "n_contracts": record.contracts_count,
            "n_findings": record.findings_count,
            "findings": [
                {
                    "id": f.finding_id,
                    "severity": f.severity,
                    "title": f.title,
                    "author": f.author,
                    "url": f.url,
                }
                for f in record.findings
            ],
        }

    @staticmethod
    def _render_report(record: ContestRecord) -> str:
        """One consolidated markdown report that Knowdit can feed to its LLM agents.

        Structure:

            # <Title>

            ## Summary
            ...

            ## Findings
            ### [H-01] Title
            **Severity:** High
            <body markdown>

            ### [M-01] Title
            ...
        """
        lines: list[str] = []
        title = record.title or record.contest_id
        lines.append(f"# {title}")
        lines.append("")

        if record.sponsor:
            lines.append(f"**Sponsor:** {record.sponsor}  ")
        if record.start_time or record.end_time:
            lines.append(
                f"**Window:** {record.start_time or '?'} → {record.end_time or '?'}  "
            )
        if record.prize_pool:
            lines.append(f"**Prize Pool:** {record.prize_pool}  ")
        lines.append(f"**Findings Repo:** {record.findings_repo}  ")
        lines.append("")

        # Sort findings: H first, then M, S, L, I, G - numerically.
        sev_order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3, "Gas": 4, "Unspecified": 5}
        sorted_findings = sorted(
            record.findings,
            key=lambda f: (
                sev_order.get(f.severity, 99),
                f.finding_id,
            ),
        )

        lines.append("## Summary")
        lines.append("")
        lines.append(
            f"This report aggregates **{len(sorted_findings)} findings** "
            f"across **{record.contracts_count} source files** for the "
            f"`{record.contest_id}` contest. Severity breakdown: "
            + ", ".join(
                f"{sev}: {sum(1 for f in sorted_findings if f.severity == sev)}"
                for sev in ("High", "Medium", "Low", "Informational", "Gas")
                if any(f.severity == sev for f in sorted_findings)
            )
            + "."
        )
        lines.append("")

        lines.append("## Findings")
        for f in sorted_findings:
            heading = f"### [{f.finding_id}] {f.title}".rstrip()
            lines.append(heading)
            lines.append("")
            lines.append(f"**Severity:** {f.severity}  ")
            if f.author:
                lines.append(f"**Author:** {f.author}  ")
            if f.url:
                lines.append(f"**Source:** <{f.url}>  ")
            lines.append("")
            lines.append(f.body_md.strip())
            lines.append("")
            lines.append("---")
            lines.append("")

        return "\n".join(lines)