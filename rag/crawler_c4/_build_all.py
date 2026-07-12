"""Build audits/reports for every contest that has data/ + report.md."""
import sys
import time
from pathlib import Path
from collections import Counter

sys.path.insert(0, ".")
from rag.crawler_c4.build_from_clones import FromCloneBuilder

raw_root = Path("c4_data/raw_reports")
out_root = Path("c4_data")
builder = FromCloneBuilder(raw_root, out_root)

ok = no_data = no_report = skipped = errors = 0
empty_ids = []
for d in sorted(raw_root.iterdir()):
    if not d.is_dir():
        continue
    cid = d.name
    if not (d / "data").exists():
        no_data += 1
        if len(empty_ids) < 5:
            empty_ids.append(f"{cid} (no data)")
        continue
    if not any((d / "data").glob("*.json")):
        no_data += 1
        if len(empty_ids) < 5:
            empty_ids.append(f"{cid} (no json)")
        continue
    try:
        t0 = time.time()
        rec = builder.build(cid)
        elapsed = time.time() - t0
        ok += 1
        if ok % 50 == 0:
            print(f"  built {ok} contests so far (last: {cid} in {elapsed:.2f}s, {len(rec.findings)} findings)")
    except Exception as exc:
        errors += 1
        print(f"  ERROR building {cid}: {exc}")

print(f"\nBuilt {ok} contests OK")
print(f"Skipped (no data/json): {no_data}")
print(f"Errors: {errors}")
if empty_ids:
    print(f"Sample empty: {empty_ids}")