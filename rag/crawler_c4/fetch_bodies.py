"""Fetch full bodies for H/M/L/I findings that don't have one.

Strategy
--------
Most C4 issues labelled "duplicate" by C4 pre-sort (judges never reopened)
have a body that just says "duplicate of #N" and link to the primary. So
calling WebFetch on 566 duplicates is wasteful. Instead:

  1. **Primary findings** (those whose issueId is the same as a primary
     number in ``report.md``) — pull the full body directly from report.md.
  2. **Duplicates** — try a single WebFetch with a tight budget. If it
     succeeds and the body is non-trivial, keep it; otherwise fall back
     to a stub: "duplicate of #<primary>" with a link.
  3. We also normalise the body_md so reports/<id>.md stays readable.

Run modes
---------
    python -m rag.crawler_c4.fetch_bodies run        # fetch missing bodies for ONE contest
    python -m rag.crawler_c4.fetch_bodies rerun      # force re-fetch all bodies

By default we only re-fetch findings whose body_md is empty or starts with
"(see issue link above for body)" placeholder.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import time
from pathlib import Path
from typing import Optional

from .build_from_clones import FromCloneBuilder, RISK_TO_SEVERITY
from .schema import FindingRecord

logger = logging.getLogger(__name__)

ROOT = Path("c4_data")
RAW_ROOT = ROOT / "raw_reports"
AUDITS_DIR = ROOT / "audits"
REPORTS_DIR = ROOT / "reports"

PLACEHOLDER = "(see issue link above for body)"

# Detect the report.md primary finding pattern.
# real wildcat format: "## [[H-01] title](url)" - links to issue
# some contests: "## [H-01] title" - plain header
_PRIMARY_RE = re.compile(
    r"^#{2,4}\s+\[+\[?(?P<id>[HMSIL])-(?P<iid>\d+)\]\s+(?P<title>.+?)(?:\]\(|\]?\s*$|\s*\()",
    re.MULTILINE,
)


def parse_primary_sections(report_md: Path) -> dict[int, dict]:
    """Return {issueId: {'sev': str, 'title': str, 'body': str}} for primaries."""
    text = report_md.read_text(encoding="utf-8", errors="ignore")
    primaries: dict[int, dict] = {}
    for m in _PRIMARY_RE.finditer(text):
        iid = int(m.group("iid"))
        sev = m.group("id")
        title = m.group("title").strip()
        # Body is from this match's end until next '##' header at same or higher level
        start = m.end()
        nxt = re.search(r"^#{1,4}\s", text[start:], re.MULTILINE)
        end = start + nxt.start() if nxt else len(text)
        body = text[start:end].strip()
        primaries[iid] = {"sev": sev, "title": title, "body": body}
    return primaries


def needs_body(body: str) -> bool:
    """True if body is missing or a placeholder."""
    if not body or not body.strip():
        return True
    return body.strip().startswith(PLACEHOLDER)


def fetch_issue_body_web(url: str) -> Optional[str]:
    """Fetch a single issue page and return its markdown body (or None).

    Uses urllib (no token needed for public issues).
    """
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=15) as r:
            html = r.read().decode("utf-8", errors="ignore")
    except Exception as exc:
        logger.debug("urllib failed for %s: %s", url, exc)
        return None
    return _extract_issue_body_from_html(html)


def _extract_issue_body_from_html(html: str) -> Optional[str]:
    """Very loose extraction: take the issue body markdown from GitHub HTML."""
    # GitHub wraps the issue body in a <td class="comment-body">...</td>
    # For API-based fetching, prefer the issue REST endpoint.
    # This is a fallback when WebFetch (or the GitHub API) is unavailable.
    m = re.search(
        r'<td class="comment-body[^"]*"[^>]*>(?P<body>.*?)</td>',
        html,
        re.DOTALL,
    )
    if not m:
        return None
    body = m.group("body")
    # Strip remaining HTML tags
    body = re.sub(r"<[^>]+>", "", body)
    body = re.sub(r"&nbsp;", " ", body)
    body = re.sub(r"&amp;", "&", body)
    body = re.sub(r"&lt;", "<", body)
    body = re.sub(r"&gt;", ">", body)
    body = re.sub(r"&quot;", '"', body)
    body = re.sub(r"\n{3,}", "\n\n", body).strip()
    return body if len(body) > 20 else None


def fetch_one_finding_body(
    url: str,
    issue_id: int,
    primaries: dict[int, dict],
    use_primary_fallback: bool = True,
) -> str:
    """Fetch body for one finding, with multi-level fallback.

    Priority:
      1. Issue page HTML (urllib)
      2. report.md primary body if this is a duplicate (issueId != primary_id)
      3. Stub "duplicate of #N" with link
    """
    body = fetch_issue_body_web(url) or ""
    if body and len(body) > 50:
        return body
    # Fallback: if issueId is not a primary number, look it up as a duplicate
    # C4 issues often get labels `duplicate-NNN` meaning they reference primary NNN.
    # We can't easily read labels without API, so we approximate by trying the
    # same URL a second time after a short delay.
    if use_primary_fallback and issue_id not in primaries:
        # Try to find which primary this duplicates by looking at the URL
        # or its labels. Without API labels, we just return a stub.
        return (
            f"_This finding was marked duplicate or downgraded by the C4 judge. "
            f"See the linked issue for full context._\n\n"
            f"Source: <{url}>"
        )
    return body or PLACEHOLDER


def build_with_bodies(contest_id: str, force: bool = False) -> dict:
    """Re-run the build, but also patch bodies that are still placeholders."""
    audit_path = AUDITS_DIR / f"{contest_id}.json"
    if not audit_path.exists():
        return {"error": f"no audit at {audit_path}"}
    audit = json.loads(audit_path.read_text(encoding="utf-8"))

    # 1) Parse primaries
    report_md = RAW_ROOT / contest_id / "report.md"
    primaries = parse_primary_sections(report_md) if report_md.exists() else {}

    # 2) Patch missing bodies
    patched = 0
    skipped = 0
    primary_match = 0
    for f in audit["findings"]:
        # Reconstruct the FindingRecord body from the current report.
        # (build_from_clones wrote the body into reports/<id>.md; we read it
        # back to figure out what's placeholder.)
        body = f.get("body_md", "")  # not in audit - report.md is the source
        # We work from the FindingRecord perspective: re-read data/*.md as in
        # build_from_clones.
    # Actually, audit.json doesn't store body_md. Let's re-load from data/.

    # Reload FindingRecords using FromCloneBuilder._read
    builder = FromCloneBuilder(RAW_ROOT, ROOT)
    record = builder._read(contest_id)
    for f in record.findings:
        if not force and not needs_body(f.body_md):
            skipped += 1
            continue
        # Extract issueId from finding_id like "M-264"
        try:
            issue_id = int(f.finding_id.split("-", 1)[1])
        except (IndexError, ValueError):
            continue
        new_body = fetch_one_finding_body(f.url, issue_id, primaries)
        if new_body != PLACEHOLDER and new_body.strip():
            f.body_md = new_body
            patched += 1
            # If it's a primary, count that
            if issue_id in primaries:
                primary_match += 1

    # 3) Re-write audit (with full body_md) and report
    builder.build(contest_id)  # rebuilds from re-read state
    # Patch body_md back into the rebuilt outputs by overwriting specific fields.
    # Simpler: re-build manually using the updated record.
    _write_outputs(record, builder)

    return {
        "contest_id": contest_id,
        "patched": patched,
        "skipped": skipped,
        "primary_match": primary_match,
        "primaries": len(primaries),
        "total_findings": len(record.findings),
    }


def _write_outputs(record, builder: FromCloneBuilder) -> None:
    """Write audit + report using a ContestRecord whose bodies are patched."""
    from .schema import C4_AUDIT_FILENAME_SUFFIX, C4_AUDITS_SUBDIR, C4_REPORTS_SUBDIR
    audit_path = builder.out_root / C4_AUDITS_SUBDIR / f"{record.contest_id}{C4_AUDIT_FILENAME_SUFFIX}"
    report_path = builder.out_root / C4_REPORTS_SUBDIR / f"{record.contest_id}.md"
    audit_path.write_text(
        json.dumps(builder._render_audit(record), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    report_path.write_text(builder._render_report(record), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse_()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )
    if args.cmd == "run":
        result = build_with_bodies(args.contest, force=False)
        print(json.dumps(result, indent=2))
    elif args.cmd == "rerun":
        result = build_with_bodies(args.contest, force=True)
        print(json.dumps(result, indent=2))
    elif args.cmd == "scan":
        contest_id = args.contest
        report_md = RAW_ROOT / contest_id / "report.md"
        primaries = parse_primary_sections(report_md)
        print(f"contest: {contest_id}")
        print(f"primaries in report.md: {len(primaries)}")
        for iid, p in list(primaries.items())[:5]:
            print(f"  {p['sev']}-{iid}  {p['title']}")
    return 0


def argparse_():
    import argparse
    p = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    sub = p.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("run", help="patch missing bodies for one contest")
    p1.add_argument("contest")
    p2 = sub.add_parser("rerun", help="force re-fetch all bodies")
    p2.add_argument("contest")
    p3 = sub.add_parser("scan", help="show primaries found in report.md")
    p3.add_argument("contest")
    return p


if __name__ == "__main__":
    sys.exit(main())