"""Debug QA body lookup."""
import json
from pathlib import Path

data_dir = Path("c4_data/raw_reports/2023-10-wildcat/data")
shown = 0
for f in sorted(data_dir.glob("*.json")):
    d = json.loads(f.read_text(encoding="utf-8"))
    if d["risk"] != "Q":
        continue
    md = f.with_suffix(".md")
    matches = list(data_dir.glob(f"{d['handle']}-Q.md"))
    print(f"{f.name}: json risk={d['risk']} handle={d['handle']} issueId={d['issueId']}")
    print(f"  candidate md: {md.name} exists={md.exists()}")
    print(f"  {d['handle']}-Q.md exists: {len(matches) > 0}")
    shown += 1
    if shown >= 3:
        break