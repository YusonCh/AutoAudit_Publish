"""Verify numeric ID build of wildcat."""
import json
from pathlib import Path

d = json.load(open("c4_data/audits/296.json", encoding="utf-8"))
print(f"contestId: {d['contestId']} (type={type(d['contestId']).__name__})")
print(f"title: {d['title']}")
print(f"slug: {d['slug']}")
print(f"startTime: {d['startTime']}")
print(f"fields: {list(d.keys())}")
print(f"nFindings: {d['nFindings']}")
print(f"details[:120]: {d['details'][:120]}")
print()
import os
print(f"audits/296.json exists: {os.path.exists('c4_data/audits/296.json')}")
print(f"reports/296.md exists: {os.path.exists('c4_data/reports/296.md')}")
print(f"audits/2023-10-wildcat.json exists (old): {os.path.exists('c4_data/audits/2023-10-wildcat.json')}")

print("\n--- 296 contracts dir ---")
contracts = Path("c4_data/contracts/296")
if contracts.exists():
    for x in sorted(contracts.iterdir()):
        if x.is_dir():
            print(f"  subdir: {x.name}")
        else:
            print(f"  file: {x.name} ({x.stat().st_size} bytes)")
    print(f"  total .sol: {sum(1 for _ in contracts.rglob('*.sol'))}")