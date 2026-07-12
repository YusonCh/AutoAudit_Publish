"""Constants and dataclasses shared across the c4_ingest pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# ------------------------------------------------------------------ #
# Layout constants - mirror knowdit-project crate expectations       #
# ------------------------------------------------------------------ #
C4_AUDITS_SUBDIR = "audits"
C4_CONTRACTS_SUBDIR = "contracts"
C4_REPORTS_SUBDIR = "reports"
C4_REPORT_FILENAME = "report.md"
C4_AUDIT_FILENAME_SUFFIX = ".json"

# Source repos we aggregate from, in priority order.
# Each contest's findings are typically split across:
#   - the official C4 contest repo (code-423n4/<id>-findings): issue list
#   - Web3Bugs (ZhangZhuoSJTU/Web3Bugs): pre-cleaned contracts + aggregated report.md
WEB3BUGS_REPO = ("ZhangZhuoSJTU", "Web3Bugs")
C4_FINDINGS_ORG = "code-423n4"

# Severity strings used by Code4rena vs the taxonomy used by Knowdit's
# FINDING_TAXONOMY (knowdit/crates/knowdit-kg/src/vulnerability.rs).
SEVERITY_MAP = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
    "info": "Informational",
    "gas": "Gas",
}


@dataclass
class FindingRecord:
    """Single audit finding scraped from a C4 issue or a report row."""

    contest_id: str
    finding_id: str  # e.g. "H-01", "M-12"
    severity: str    # "High" / "Medium" / "Low" / "Informational" / "Gas"
    title: str
    body_md: str     # raw markdown body of the issue
    author: str = ""
    url: str = ""
    duplicates: list[str] = field(default_factory=list)


@dataclass
class ContestRecord:
    """Bundle of everything we fetched for one contest."""

    contest_id: str          # slug e.g. "2023-10-wildcat"
    numeric_id: int = 0      # C4 numeric contestId e.g. 296 (matches knowdit's <u32>)
    title: str = ""
    sponsor: str = ""
    repo_url: str = ""
    findings_repo: str = ""
    start_time: str = ""
    end_time: str = ""
    prize_pool: str = ""
    league: str = ""
    details: str = ""        # human-readable description for knowdit AuditMeta.details
    contracts: list[dict[str, Any]] = field(default_factory=list)  # [{"path": "...", "content": "..."}]
    findings: list[FindingRecord] = field(default_factory=list)
    source: str = "code4rena"  # "code4rena" or "web3bugs"

    @property
    def contracts_count(self) -> int:
        return len(self.contracts)

    @property
    def findings_count(self) -> int:
        return len(self.findings)