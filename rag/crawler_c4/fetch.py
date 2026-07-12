"""Fetch Code4rena contests into the on-disk layout Knowdit expects.

Strategy
--------
Knowdit's ``learn c4`` command (knowdit/crates/knowdit-project/src/c4.rs)
expects:

    <root>/audits/<id>.json
    <root>/contracts/<id>/**/*.sol
    <root>/reports/<id>.md

where each ``<id>`` is a contest slug like ``2023-10-wildcat``. We support two
sources per contest, picked in priority order:

1. **code-423n4/<id>-findings** - the canonical C4 issue tracker.
   - Issues themselves are the audit findings (H-01, M-01, …).
   - Source code is *not* available here, so we fall back to source (2).
2. **ZhangZhuoSJTU/Web3Bugs** - the curated mirror maintained for the Web3Bugs
   paper. It already ships pre-cleaned Solidity files under
   ``contracts/<contest>/`` and an aggregated ``reports/<contest>.md``.

We pull source code only from Web3Bugs (C4 itself does not host the audited
contracts). Findings, however, are best sourced from C4's own repos because
they include the original markdown context (Impact, Proof of Concept, Tools
Used) the Knowdit prompts explicitly ask for.
"""

from __future__ import annotations

import base64
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from .http_client import GithubClient
from .schema import (
    C4_FINDINGS_ORG,
    C4_REPORT_FILENAME,
    ContestRecord,
    FindingRecord,
    SEVERITY_MAP,
    WEB3BUGS_REPO,
)

logger = logging.getLogger(__name__)

# Pattern that catches a "## [H-01] Title" header in aggregated reports.
_FINDING_HEADER_RE = re.compile(
    r"^#{2,4}\s*\[(?P<id>[HMSILG]-\d{1,3})\]\s*(?P<title>.+?)\s*$",
    re.MULTILINE,
)
# Pattern that catches "**Severity:** High" or "Risk: High" etc.
_SEVERITY_RE = re.compile(
    r"(?:Risk|Severity|Impact)\s*[:\-]\s*\*?\*?(?P<sev>High|Medium|Low|Informational|Info|Gas)\b",
    re.IGNORECASE,
)

# Title patterns that mark a NON-finding report (we drop these from the
# findings list). Matches the standard C4 issue tracker conventions:
#   - "QA report by xxx"
#   - "Gas report by xxx"
#   - "Analysis by xxx"
#   - any issue whose body opens with "#/## QA Report" or "Gas Optimizations"
_NON_FINDING_TITLE_RE = re.compile(
    r"\b(qa\s*report|gas\s*report|analysis|low\s*quality)\b",
    re.IGNORECASE,
)
_NON_FINDING_BODY_RE = re.compile(
    r"^\s*#{1,3}\s*(qa\s*report|gas\s*report|analysis)\b",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass
class C4ContestFetcher:
    """Fetch one or more Code4rena contests into memory."""

    token: Optional[str] = None
    rate_limit_delay: float = 0.4
    client: GithubClient = field(init=False)

    def __post_init__(self):
        self.client = GithubClient(token=self.token, rate_limit_delay=self.rate_limit_delay)

    # ------------------------------------------------------------------ #
    # Contest discovery                                                   #
    # ------------------------------------------------------------------ #
    def iter_contest_ids_from_web3bugs(self) -> Iterator[str]:
        """Yield every contest directory under Web3Bugs/contracts/."""
        entries = self.client.list_tree(WEB3BUGS_REPO[0], WEB3BUGS_REPO[1], "contracts")
        for entry in entries or []:
            if entry.get("type") == "dir":
                yield entry["name"]

    # ------------------------------------------------------------------ #
    # Single contest: contracts                                           #
    # ------------------------------------------------------------------ #
    def fetch_contracts(self, contest_id: str) -> list[dict]:
        """Return a list of ``{"path", "content"}`` dicts for every .sol under Web3Bugs/contracts/<id>/.

        Falls back to an empty list if the contest is not mirrored on Web3Bugs.
        """
        out: list[dict] = []
        try:
            tree = self.client.list_tree(WEB3BUGS_REPO[0], WEB3BUGS_REPO[1], f"contracts/{contest_id}")
        except Exception as exc:
            logger.warning("Web3Bugs contracts/%s not found: %s", contest_id, exc)
            return out

        for entry in tree or []:
            if entry.get("type") != "file" or not entry["name"].endswith(".sol"):
                continue
            rel_path = f"contracts/{contest_id}/{entry['name']}"
            try:
                raw = self.client.download_raw(WEB3BUGS_REPO[0], WEB3BUGS_REPO[1], rel_path)
            except Exception as exc:
                logger.warning("Download %s failed: %s", rel_path, exc)
                continue
            out.append({"path": entry["name"], "content": raw})
        return out

    # ------------------------------------------------------------------ #
    # Single contest: findings                                            #
    # ------------------------------------------------------------------ #
    def fetch_findings_from_c4(self, contest_id: str) -> list[FindingRecord]:
        """Pull every real finding from ``code-423n4/<id>-findings``.

        Code4rena issue trackers mix four kinds of closed issues, and we
        keep only the *findings* (H-01, M-12 …).  We discard:

        * **PRs** — issues with a ``pull_request`` key (mitigation reviews).
        * **QA reports** — title or first heading matches ``qa report``.
        * **Gas reports** — title or first heading matches ``gas report``.
        * **Analysis** — title or first heading matches ``analysis``.

        Severity is parsed from the issue body, *not* from labels.  We look
        for a line like ``**Impact:** High`` / ``**Severity:** Medium`` and
        fall back to ``Risk: High`` patterns.  Labels on C4 issues often
        look like ``"1 (High)"`` or ``"sherlock"`` so they are unreliable.
        """
        repo = f"{contest_id}-findings"
        try:
            issues = self.client.list_issues(C4_FINDINGS_ORG, repo, state="closed")
        except Exception as exc:
            logger.warning("C4 %s fetch failed: %s", repo, exc)
            return []

        findings: list[FindingRecord] = []
        for issue in issues:
            # 1) PRs
            if "pull_request" in issue:
                continue

            title = (issue.get("title") or "").strip()
            body = issue.get("body") or ""

            # 2) Filter bulk QA / Gas / Analysis reports.
            if _NON_FINDING_TITLE_RE.search(title):
                continue
            if body and _NON_FINDING_BODY_RE.search(body[:400]):
                continue

            # 3) Finding ID comes from the title (C4 standard: "[H-01] ...").
            labels = {lab["name"].lower(): lab["name"] for lab in issue.get("labels", [])}
            fid = self._extract_finding_id(title, labels)
            if not fid:
                # No H-/M-/S-/L-/I- prefix → not a finding (e.g. a sherlock
                # cross-link). Skip.
                continue

            # 4) Severity from the body, not the labels.
            sev = self._extract_severity_from_body(body) or self._label_to_severity(labels)

            findings.append(
                FindingRecord(
                    contest_id=contest_id,
                    finding_id=fid,
                    severity=sev,
                    title=title,
                    body_md=body,
                    author=(issue.get("user") or {}).get("login", ""),
                    url=issue.get("html_url", ""),
                )
            )
        return findings

    @staticmethod
    def _extract_severity_from_body(body: str) -> str:
        """Look for ``**Impact:** High`` style markers, then plain ``Risk: High``."""
        if not body:
            return ""
        for pattern in (
            re.compile(r"\*\*Impact\s*[:\-]\*\*\s*(?P<sev>High|Medium|Low|Informational|Info|Gas)\b", re.IGNORECASE),
            re.compile(r"\*\*Severity\s*[:\-]\*\*\s*(?P<sev>High|Medium|Low|Informational|Info|Gas)\b", re.IGNORECASE),
            re.compile(r"\*\*Risk\s*[:\-]\*\*\s*(?P<sev>High|Medium|Low|Informational|Info|Gas)\b", re.IGNORECASE),
            re.compile(r"^Risk\s*[:\-]\s*(?P<sev>High|Medium|Low|Informational|Info|Gas)\b", re.IGNORECASE | re.MULTILINE),
        ):
            m = pattern.search(body)
            if m:
                return SEVERITY_MAP.get(m.group("sev").lower(), m.group("sev").capitalize())
        return ""

    @staticmethod
    def _label_to_severity(labels: dict[str, str]) -> str:
        for key, raw in labels.items():
            if "severity" not in key and "risk" not in key:
                continue
            for token, canonical in SEVERITY_MAP.items():
                if token in key or token.lower() in raw.lower():
                    return canonical
        return "Unspecified"

    @staticmethod
    def _extract_finding_id(title: str, labels: dict[str, str]) -> str:
        """Pull the ``H-01`` style ID from the issue title.

        Examples that match:
            "[H-01] Reentrancy in withdraw()"
            "H-01: Reentrancy in withdraw()"
            "Reentrancy in withdraw() (H-01)"
        """
        m = re.search(r"\[?\b([HMSILG])-(\d{1,3})\b\]?", title)
        if m:
            return f"{m.group(1).upper()}-{int(m.group(2)):02d}"
        # Last-ditch: search label text.
        for raw in labels.values():
            m = re.search(r"\b([HMSILG])-(\d{1,3})\b", raw)
            if m:
                return f"{m.group(1).upper()}-{int(m.group(2)):02d}"
        return ""

    # ------------------------------------------------------------------ #
    # Single contest: aggregated markdown report                          #
    # ------------------------------------------------------------------ #
    def fetch_aggregated_report(self, contest_id: str) -> str:
        """Try to fetch the pre-aggregated ``reports/<id>.md`` from Web3Bugs."""
        rel = f"reports/{contest_id}.md"
        try:
            return self.client.download_raw(WEB3BUGS_REPO[0], WEB3BUGS_REPO[1], rel)
        except Exception as exc:
            logger.warning("Web3Bugs %s missing: %s", rel, exc)
            return ""

    # ------------------------------------------------------------------ #
    # Single contest: all-in-one                                          #
    # ------------------------------------------------------------------ #
    def fetch_contest(self, contest_id: str) -> ContestRecord:
        """Pull everything we can find for ``contest_id`` from public sources."""
        record = ContestRecord(contest_id=contest_id)
        record.contracts = self.fetch_contracts(contest_id)
        record.findings = self.fetch_findings_from_c4(contest_id)
        record.findings_repo = f"https://github.com/{C4_FINDINGS_ORG}/{contest_id}-findings"
        record.repo_url = f"https://github.com/{C4_FINDINGS_ORG}/{contest_id}"
        record.source = "code4rena+web3bugs" if record.contracts else "code4rena"
        return record

    # ------------------------------------------------------------------ #
    # Batch                                                               #
    # ------------------------------------------------------------------ #
    def iter_contests(
        self,
        contest_ids: Optional[list[str]] = None,
        only_with_contracts: bool = False,
    ) -> Iterator[ContestRecord]:
        """Iterate contests.

        - ``contest_ids`` is the explicit allow-list; if None we discover via Web3Bugs.
        - ``only_with_contracts=True`` skips contests where we have no Solidity source.
        """
        if contest_ids is None:
            contest_ids = list(self.iter_contest_ids_from_web3bugs())
        for cid in contest_ids:
            rec = self.fetch_contest(cid)
            if only_with_contracts and not rec.contracts:
                logger.info("Skip %s (no contracts)", cid)
                continue
            yield rec