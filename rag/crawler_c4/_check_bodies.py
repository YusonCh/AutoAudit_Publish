"""Show H/M/L primary body samples."""
import json
a = json.load(open("c4_data/audits/2023-10-wildcat.json", encoding="utf-8"))
print("=== H/M/L primary findings with substantial bodies ===")
shown = 0
for f in a["findings"]:
    body = f.get("body_md", "").strip()
    if f["severity"] in ("High", "Medium", "Low", "Informational") and len(body) > 300:
        print(f"\n=== {f['id']} {f['severity']} {f['title'][:60]} ===")
        print(f"author={f['author']} url={f['url']}")
        print(f"body length: {len(body)}")
        print(body[:600])
        print("...[truncated]")
        shown += 1
        if shown >= 2:
            break

print("\n\n=== H/M/L findings WITHOUT body (should be 2) ===")
shown = 0
for f in a["findings"]:
    body = f.get("body_md", "").strip()
    if f["severity"] in ("High", "Medium", "Low", "Informational") and not body:
        print(f"  {f['id']} {f['severity']} {f['title'][:60]}")
        shown += 1
        if shown >= 5: break