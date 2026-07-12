"""Smoke test: build wildcat from clone, print summary, verify outputs."""
import sys
from pathlib import Path

sys.path.insert(0, ".")
from rag.crawler_c4.build_from_clones import FromCloneBuilder

builder = FromCloneBuilder(
    raw_root=Path("c4_data/raw_reports"),
    out_root=Path("c4_data"),
)
record = builder.build("2023-10-wildcat")
print(f"contest_id      : {record.contest_id}")
print(f"title           : {record.title}")
print(f"sponsor         : {record.sponsor}")
print(f"repo_url        : {record.repo_url}")
print(f"findings_repo   : {record.findings_repo}")
print(f"findings        : {len(record.findings)}")
from collections import Counter
sev = Counter(f.severity for f in record.findings)
for s, c in sev.most_common():
    print(f"  {s:14}: {c}")

# Verify files
audit = Path("c4_data/audits/2023-10-wildcat.json")
report = Path("c4_data/reports/2023-10-wildcat.md")
contracts = Path("c4_data/contracts/2023-10-wildcat/src")
print(f"\naudit exists    : {audit.exists()} ({audit.stat().st_size if audit.exists() else 0} bytes)")
print(f"report exists   : {report.exists()} ({report.stat().st_size if report.exists() else 0} bytes)")
print(f"contracts exist : {contracts.exists()} ({sum(1 for _ in contracts.rglob('*.sol'))} .sol)")
