"""Knowdit-style sanity check on c4_data/2023-10-wildcat."""
import json
from pathlib import Path
from collections import Counter

ROOT = Path("c4_data")
CID = "2023-10-wildcat"

audit_path = ROOT / "audits" / f"{CID}.json"
report_path = ROOT / "reports" / f"{CID}.md"
contracts_dir = ROOT / "contracts" / CID / "src"

errors = []
warnings = []
info = []

# 1) audit.json
if not audit_path.exists():
    errors.append(f"MISSING {audit_path}")
else:
    a = json.loads(audit_path.read_text(encoding="utf-8"))
    info.append(f"audit.json: id={a['id']!r} sponsor={a['sponsor']!r} title={a['title']!r}")
    info.append(f"  n_findings={a['n_findings']}, finding list len={len(a['findings'])}")
    # unique ids?
    ids = [f["id"] for f in a["findings"]]
    if len(set(ids)) != len(ids):
        errors.append(f"  duplicate finding ids in audit JSON")
    # url field present
    missing_url = [f["id"] for f in a["findings"] if not f.get("url")]
    if missing_url:
        warnings.append(f"  {len(missing_url)} findings without url (first 3: {missing_url[:3]})")
    # severity distribution
    sev = Counter(f["severity"] for f in a["findings"])
    info.append(f"  severity: {dict(sev)}")

# 2) report.md
if not report_path.exists():
    errors.append(f"MISSING {report_path}")
else:
    r = report_path.read_text(encoding="utf-8")
    info.append(f"report.md: {len(r)} chars, {r.count(chr(10))} lines")
    if not r.startswith("# "):
        errors.append("  report.md does not start with # heading")
    if "## Findings" not in r:
        errors.append("  report.md has no '## Findings' section")
    n_sections = r.count("\n### [")
    info.append(f"  ### sections: {n_sections}")
    n_bodies = r.count("(see issue link above for body)")
    info.append(f"  findings with body: {n_sections - n_bodies}")
    info.append(f"  findings without body (need issue fetch): {n_bodies}")

# 3) contracts/
if not contracts_dir.exists():
    errors.append(f"MISSING {contracts_dir}")
else:
    sols = list(contracts_dir.rglob("*.sol"))
    info.append(f"contracts/<id>/src: {len(sols)} .sol files")
    if len(sols) < 5:
        errors.append("  very few .sol files - probably broken clone")
    total_kb = sum(s.stat().st_size for s in sols) // 1024
    info.append(f"  total .sol size: {total_kb} KB")
    # Sample
    for s in sols[:3]:
        info.append(f"  - {s.relative_to(contracts_dir)}: {s.stat().st_size} B")

print("=== INFO ===")
for line in info: print(line)
print("\n=== WARNINGS ===")
for line in warnings: print(line)
print("\n=== ERRORS ===")
for line in errors: print(line)

print("\n=== VERDICT ===")
if errors:
    print("FAIL")
else:
    print("OK - Knowdit can consume this directory")
