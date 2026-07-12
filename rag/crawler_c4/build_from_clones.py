"""Convert an *already cloned* code-423n4/<id>-findings repo into the
Knowdit on-disk layout, **without making a single GitHub API call**.

Input layout (produced by ``git clone`` or by downloading the codeload zip):

    c4_data/raw_reports/<id>/
        README.md
        report.md          # judges' consolidated report (frontmatter + body)
        data/
            <handle>-<issueId>.json   # 6-field metadata per issue
            <handle>-<issueId>.md     # full writeup for QA / Gas / Analysis
            <handle>-Q.md             # warden's QA bulk report
            <handle>-G.md             # warden's Gas bulk report
            <handle>-Analysis.md      # warden's Analysis

Output layout (consumed by knowdit ``learn c4``):

    c4_data/
        audits/<numeric_id>.json    # e.g. 296.json (C4 contestId, NOT the slug)
        reports/<numeric_id>.md     # audit report markdown for LLM context
        contracts/<numeric_id>/     # Solidity sources directly under here
            <file>.sol
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from .schema import (
    C4_AUDIT_FILENAME_SUFFIX,
    C4_AUDITS_SUBDIR,
    C4_CONTRACTS_SUBDIR,
    C4_REPORT_FILENAME,
    C4_REPORTS_SUBDIR,
    ContestRecord,
    FindingRecord,
    SEVERITY_MAP,
)

logger = logging.getLogger(__name__)

# Map the C4 JSON ``risk`` code to our Severity enum.
#   "3" -> High   (judge primary)
#   "2" -> Medium
#   "1" -> Low
#   "0" -> Informational
#   "Q" -> QA (kept as a separate finding kind)
#   "G" -> Gas
#   "Analysis" -> Analysis
RISK_TO_SEVERITY = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Informational",
    "Q": "QA",
    "G": "Gas",
    "Analysis": "Analysis",
}

# Match a primary header like:
#   "## [[H-01] Title with brackets](https://github.com/.../issues/506)"
#   "## [M-12] Title"                            (plain variant)
# The (issueId) is always the GitHub issue number embedded in the markdown
# link URL when present. We need that number, not the judge-assigned H-01,
# so the primary body maps to the actual GitHub JSON file by issueId.
_PRIMARY_HEAD_RE = re.compile(
    r"^#{2,4}\s+\[+\[?(?P<id>[HMSIL])-(?P<seq>\d+)\][^\n]*?issues/(?P<iid>\d+)",
    re.MULTILINE,
)

# Reading the report.md frontmatter (---\nkey: value\n---).
_FRONTMATTER_RE = re.compile(r"^---\s*\n(?P<body>.*?)\n---\s*\n", re.DOTALL)
# YAML-style frontmatter kv. ``contest: 296`` (unquoted int) and
# ``sponsor: "Foo"`` (quoted string) are both common in C4 reports.
_FM_KV_RE = re.compile(
    r'^(?P<k>\w+)\s*:\s*"(?P<v>.*?)"\s*$|^^(?P<k2>\w+)\s*:\s*(?P<v2>[^"\n][^\n]*?)\s*$',
    re.MULTILINE,
)

# H-XX / M-XX / L-XX heading inside report.md (judges' primary findings only).
_REPORT_FINDING_RE = re.compile(
    r"^#{2,4}\s+\[(?P<id>[HMSIL]-\d{1,3})\]\s+(?P<title>.+?)(?:\]\(|\s*$)",
    re.MULTILINE,
)


def _numeric_basename(record: ContestRecord, ext: str) -> str:
    """Return ``{numeric_id}{ext}`` for knowdit-compatible filenames.

    Falls back to the slug id when frontmatter ``contest:`` was missing.
    """
    nid = int(record.numeric_id) if record.numeric_id else 0
    base = str(nid) if nid else record.contest_id
    return f"{base}{ext}"


class FromCloneBuilder:
    """Build Knowdit artifacts from a local clone of a C4 findings repo."""

    def __init__(self, raw_root: Path, out_root: Path):
        self.raw_root = Path(raw_root)
        self.out_root = Path(out_root)
        (self.out_root / C4_AUDITS_SUBDIR).mkdir(parents=True, exist_ok=True)
        (self.out_root / C4_REPORTS_SUBDIR).mkdir(parents=True, exist_ok=True)
        (self.out_root / C4_CONTRACTS_SUBDIR).mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    # Public                                                              #
    # ------------------------------------------------------------------ #
    def build(self, contest_id: str) -> ContestRecord:
        """Build a ContestRecord (and write the artifacts) for one contest."""
        record = self._read(contest_id)
        # Audit JSON (knowdit expects <numeric_id>.json)
        audit_path = self.out_root / C4_AUDITS_SUBDIR / _numeric_basename(record, C4_AUDIT_FILENAME_SUFFIX)
        audit_path.write_text(
            json.dumps(self._render_audit(record), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        # Report markdown (knowdit expects <numeric_id>.md)
        report_path = self.out_root / C4_REPORTS_SUBDIR / _numeric_basename(record, ".md")
        report_path.write_text(self._render_report(record), encoding="utf-8")
        return record

    # ------------------------------------------------------------------ #
    # Reading                                                             #
    # ------------------------------------------------------------------ #
    def _read(self, contest_id: str) -> ContestRecord:
        src = self.raw_root / contest_id
        if not src.exists():
            raise FileNotFoundError(
                f"no cloned report at {src} - run `clone-reports` first"
            )
        record = ContestRecord(
            contest_id=contest_id,
            title="",
            sponsor="",
            repo_url="",
            findings_repo=f"https://github.com/code-423n4/{contest_id}-findings",
        )
        # 1) frontmatter
        report_path = src / "report.md"
        if report_path.exists():
            fm = self._parse_frontmatter(report_path.read_text(encoding="utf-8"))
            record.title = fm.get("title", "")
            record.sponsor = fm.get("sponsor", "")
            record.repo_url = (
                fm.get("repo")
                or fm.get("audited_repo")
                or fm.get("codebase")
                or ""
            )
            record.start_time = fm.get("date", "")
            # C4 frontmatter key `contest:` is the numeric contestId (e.g. 296).
            try:
                record.numeric_id = int(fm.get("contest", "0"))
            except (ValueError, TypeError):
                record.numeric_id = 0
        # 2) data/*.json - all 731+ issues
        # First, parse primary sections from report.md so we can attach their
        # full body to the primary issueId.
        report_md_path = src / "report.md"
        primary_bodies: dict[int, str] = {}
        if report_md_path.exists():
            text = report_md_path.read_text(encoding="utf-8", errors="ignore")
            for m in _PRIMARY_HEAD_RE.finditer(text):
                iid = int(m.group("iid"))
                # Find end of header line (closing ')' of markdown link)
                eol = text.find("\n", m.start())
                if eol == -1:
                    eol = len(text)
                # Find next same-or-higher-level header
                nxt = re.search(r"^#{1,4}\s", text[eol:], re.MULTILINE)
                end = eol + nxt.start() if nxt else len(text)
                primary_bodies[iid] = text[eol:end].strip()
        data_dir = src / "data"
        if data_dir.exists():
            for jf in sorted(data_dir.glob("*.json")):
                try:
                    d = json.loads(jf.read_text(encoding="utf-8"))
                except Exception as exc:
                    logger.warning("bad json %s: %s", jf.name, exc)
                    continue
                risk = d.get("risk", "")
                sev = RISK_TO_SEVERITY.get(risk, "Unspecified")
                # Normalise the synthetic "QA / Gas / Analysis" kinds
                if risk == "Q":
                    fid = f"Q-{d['issueId']}"
                elif risk == "G":
                    fid = f"G-{d['issueId']}"
                elif risk == "Analysis":
                    fid = f"A-{d['issueId']}"
                elif risk in ("2", "3", "1", "0"):
                    fid = f"{sev[0]}-{d['issueId']}"
                else:
                    fid = f"X-{d['issueId']}"
                # Body lookup priority:
                #   1. report.md primary section (H/M/L primary findings) - high-quality judge-published body
                #   2. data/<handle>-<issueId>.md (paired warden writeup) - rare
                #   3. data/<handle>-Q.md / -G.md / -Analysis.md - warden's bulk report
                #      (covers all his QA/Gas/Analysis issues - this is the actual location
                #      for Q/G/A findings since they're uploaded as one file per warden)
                body = ""
                if d["issueId"] in primary_bodies:
                    body = primary_bodies[d["issueId"]]
                else:
                    md_candidate = jf.with_suffix(".md")
                    if md_candidate.exists():
                        body = md_candidate.read_text(encoding="utf-8")
                    elif risk in ("Q", "G", "Analysis"):
                        # warden's bulk report file
                        bulk_kind = {"Q": "Q", "G": "G", "Analysis": "Analysis"}[risk]
                        bulk = data_dir / f"{d['handle']}-{bulk_kind}.md"
                        if bulk.exists():
                            body = bulk.read_text(encoding="utf-8")
                    elif risk in ("2", "3", "1", "0"):
                        # duplicate H/M/L: lookup warden's QA/Gas bulk report for context,
                        # then add a stub explaining it's a duplicate.
                        handle = d.get("handle", "")
                        bulk_q = data_dir / f"{handle}-Q.md"
                        bulk_g = data_dir / f"{handle}-G.md"
                        bulk = bulk_q if bulk_q.exists() else (bulk_g if bulk_g.exists() else None)
                        body = (
                            f"_This is a duplicate or downgraded finding. "
                            f"For the full context see the primary issue._\n\n"
                            f"Source: {d.get('issueUrl', '')}"
                            + (f"\n\nAuthor's related report: {bulk.name}" if bulk else "")
                        )
                record.findings.append(
                    FindingRecord(
                        contest_id=contest_id,
                        finding_id=fid,
                        severity=sev,
                        title=d.get("title", ""),
                        body_md=body,
                        author=d.get("handle", ""),
                        url=d.get("issueUrl", ""),
                    )
                )
        return record

    @staticmethod
    def _parse_frontmatter(text: str) -> dict[str, str]:
        m = _FRONTMATTER_RE.match(text)
        if not m:
            return {}
        body = m.group("body")
        out: dict[str, str] = {}
        for kv in _FM_KV_RE.finditer(body):
            k = kv.group("k") or kv.group("k2")
            v = kv.group("v") if kv.group("v") is not None else kv.group("v2")
            out[k] = v.strip().strip('"') if v else ""
        return out

    # ------------------------------------------------------------------ #
    # Rendering                                                           #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _render_audit(record: ContestRecord) -> dict[str, Any]:
        """Emit the JSON schema that knowdit's ``AuditMeta`` deserializes from.

        Required fields (per ``knowdit-project/src/c4.rs``):
            contestId : u32
            title     : str
        Optional fields:
            slug, startTime, endTime, details

        We also include the full findings list so the RAG pipeline has it
        without re-parsing ``raw_reports/<id>/``. Each finding entry has
        ``id``, ``severity``, ``title``, ``author``, ``url``, ``body_md``.
        """
        # Build the human-readable details blob that the LLM prompt uses.
        details_lines = []
        if record.sponsor:
            details_lines.append(f"Sponsor: {record.sponsor}")
        if record.findings_repo:
            details_lines.append(f"Findings repo: {record.findings_repo}")
        if record.repo_url:
            details_lines.append(f"Audited repo: {record.repo_url}")
        details_lines.append(f"Source: {record.source}")
        details_lines.append(f"Total findings: {len(record.findings)}")

        out: dict[str, Any] = {
            "contestId": int(record.numeric_id) if record.numeric_id else 0,
            "title": record.title or record.contest_id,
            "slug": record.contest_id,
        }
        if record.start_time:
            out["startTime"] = record.start_time
        if record.end_time:
            out["endTime"] = record.end_time
        out["details"] = "\n".join(details_lines)

        # Additional metadata useful downstream (knowdit ignores unknown fields).
        out["sponsor"] = record.sponsor
        out["repoUrl"] = record.repo_url
        out["findingsRepo"] = record.findings_repo
        out["nFindings"] = len(record.findings)
        out["source"] = record.source
        out["findings"] = [
            {
                "id": f.finding_id,
                "severity": f.severity,
                "title": f.title,
                "author": f.author,
                "url": f.url,
                "body_md": f.body_md or "",
            }
            for f in record.findings
        ]
        return out

    @staticmethod
    def _render_report(record: ContestRecord) -> str:
        """Single consolidated markdown report."""
        lines: list[str] = []
        title = record.title or record.contest_id
        lines.append(f"# {title}")
        lines.append("")
        if record.sponsor:
            lines.append(f"**Sponsor:** {record.sponsor}  ")
        if record.start_time:
            lines.append(f"**Date:** {record.start_time}  ")
        if record.repo_url:
            lines.append(f"**Audited Repo:** <{record.repo_url}>  ")
        lines.append(f"**Findings Repo:** <{record.findings_repo}>  ")
        lines.append("")

        # Severity summary
        sev_counts: dict[str, int] = {}
        for f in record.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        order = ["High", "Medium", "Low", "Informational", "QA", "Gas", "Analysis"]
        parts = [f"{s}: {sev_counts.get(s, 0)}" for s in order if sev_counts.get(s)]
        lines.append(
            f"This report contains **{len(record.findings)} findings**: "
            + ", ".join(parts)
            + "."
        )
        lines.append("")

        # Sort: High -> Medium -> Low -> Info -> QA -> Gas -> Analysis
        sev_order = {s: i for i, s in enumerate(order)}
        sorted_findings = sorted(
            record.findings,
            key=lambda f: (sev_order.get(f.severity, 99), f.finding_id),
        )

        lines.append("## Findings")
        for f in sorted_findings:
            lines.append(f"### [{f.finding_id}] {f.title}".rstrip())
            lines.append("")
            lines.append(f"**Severity:** {f.severity}  ")
            if f.author:
                lines.append(f"**Author:** {f.author}  ")
            if f.url:
                lines.append(f"**Source:** <{f.url}>  ")
            lines.append("")
            body = f.body_md.strip() or "(see issue link above for body)"
            lines.append(body)
            lines.append("")
            lines.append("---")
            lines.append("")
        return "\n".join(lines)
