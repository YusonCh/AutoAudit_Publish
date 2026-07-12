"""List every public C4 findings repo using anonymous API."""
import json
import time
import urllib.request

all_repos: list[dict] = []
for page in range(1, 10):
    url = (
        f"https://api.github.com/orgs/code-423n4/repos?per_page=100&page={page}&type=public"
    )
    try:
        data = json.load(urllib.request.urlopen(url, timeout=20))
    except Exception as exc:
        print(f"page {page} end: {exc}")
        break
    if not data:
        print(f"page {page}: empty")
        break
    all_repos.extend(data)
    print(f"page {page}: {len(data)} repos (total {len(all_repos)})")
    time.sleep(0.3)

findings = [r for r in all_repos if r["name"].endswith("-findings")]
findings.sort(key=lambda r: r["name"])

print(f"TOTAL findings repos: {len(findings)}")
if findings:
    print(f"first: {findings[0]['name']}")
    print(f"last : {findings[-1]['name']}")
    has = next((r for r in findings if "2023-10-wildcat" in r["name"]), None)
    print(f"contains 2023-10-wildcat? {has is not None}")
    if has:
        print("  url:", has.get("html_url"))
        print("  size_kb:", has.get("size"))
        print("  default_branch:", has.get("default_branch"))

json.dump(findings, open("c4_data/_all_findings_repos.json", "w"), indent=1)
print("saved to c4_data/_all_findings_repos.json")