"""Inspect current audit JSON state and existing layouts."""
import json
from pathlib import Path

audits_dir = Path("c4_data/audits")
numeric_audits = []
slug_audits = []
for f in audits_dir.glob("*.json"):
    try:
        d = json.loads(f.read_text(encoding="utf-8"))
        cid = d.get("contestId")
        if cid and isinstance(cid, int) and cid > 0:
            numeric_audits.append((cid, f.name))
        else:
            slug_audits.append(f.name)
    except Exception:
        slug_audits.append(f.name)

print(f"audits with contestId: {len(numeric_audits)}")
print(f"audits without (slug only): {len(slug_audits)}")
print()
print("first 5 numeric:")
for c, n in numeric_audits[:5]:
    print(f"  {c} -> {n}")
print()
print("first 5 slug-only (no contestId):")
for n in slug_audits[:5]:
    print(f"  {n}")

# Old schema
print()
print("--- existing audits/2023-10-wildcat.json schema (older format) ---")
d = json.load(open("c4_data/audits/2023-10-wildcat.json", encoding="utf-8"))
print(f"  has contestId: {'contestId' in d}")
print(f"  has id: {'id' in d}, id value={d.get('id')}")
print(f"  fields: {list(d.keys())}")

# Contracts layout
print()
print("--- contracts/ layouts ---")
for d in sorted(Path("c4_data/contracts").iterdir())[:5]:
    if d.is_dir():
        has_src = (d / "src").exists()
        print(f"  {d.name}/  has_src_subdir={has_src}")

# Look for any numeric-ID contests that have BOTH audits AND contracts
print()
print("--- contests where audits/<n>.json and contracts/<n>/ both exist ---")
matching = []
for f in audits_dir.glob("*.json"):
    stem = f.stem
    if stem.isdigit():
        if (Path("c4_data/contracts") / stem).exists():
            matching.append(stem)
print(f"  matching: {len(matching)}, first 5: {matching[:5]}")