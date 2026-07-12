"""Read one High finding's actual GitHub issue body — but since we already
have the cloned repo, this script just demonstrates the *what* (count, ids)
we would otherwise need API for.

The cloned C4 repo only stores:
  - 154 MD files: QA / Gas / Analysis bulk reports
  - 731 JSON files: per-issue metadata
The H/M/L body text itself is NOT in the cloned repo. So we have 2 options:
  (A) Use the GitHub Issues REST API to fetch each issue body (1 API call
      per issue = 575 calls for H+M only). With a fine-grained PAT that's
      5000/h - fine.
  (B) Aggregate from issue exports - but the repo doesn't ship those.

For NOW (this script), we just print the H+M issueIds and show what we have
locally for wildcat, so we can run a build with what we have."""
import json
import os
from collections import Counter
from pathlib import Path

DATA = Path("c4_data/raw_reports/2023-10-wildcat/data")
files = sorted(os.listdir(DATA))

# Risk code mapping (discovered empirically)
RISK_LABEL = {
    "3": "H",   # 3 (High Risk)
    "2": "M",   # 2 (Medium Risk)
    "1": "L",   # 1 (Low Risk) - none here
    "0": "I",   # 0 (Non-critical / Informational)
    "Q": "Q",   # QA
    "G": "G",   # Gas
    "Analysis": "A",
}

risks = Counter()
h_and_m_ids = []
for f in files:
    if not f.endswith(".json"):
        continue
    d = json.load(open(DATA / f, encoding="utf-8"))
    risks[d["risk"]] += 1
    if d["risk"] in ("2", "3"):
        h_and_m_ids.append(d["issueId"])

print("risk distribution in wildcat:")
for r, c in risks.most_common():
    print(f"  {r} ({RISK_LABEL.get(r, '?')}): {c}")

print(f"\nH+M total: {len(h_and_m_ids)}")
print("first 10 H/M issue ids:", h_and_m_ids[:10])

# Show the aggregated report.md also has the full content for H/M findings
report = (DATA.parent / "report.md").read_text(encoding="utf-8")
print(f"\nreport.md total chars: {len(report)}")
# Search for "[H-" markers in report.md (it does include the full finding text)
import re
h_headers = re.findall(r"^##\s+\[H-\d+\].*?$", report, re.MULTILINE)
m_headers = re.findall(r"^##\s+\[M-\d+\].*?$", report, re.MULTILINE)
print(f"[H-XX] sections in report.md: {len(h_headers)}")
print(f"[M-XX] sections in report.md: {len(m_headers)}")
print("first 3 H sections:")
for h in h_headers[:3]:
    print(" ", h)
