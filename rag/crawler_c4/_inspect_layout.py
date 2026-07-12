"""Inspect c4_data layout for the first 20 contests (sorted by dir name)."""
import json
from pathlib import Path

ROOT = Path("c4_data")
RAW = ROOT / "raw_reports"
AUDITS = ROOT / "audits"
REPORTS = ROOT / "reports"
CONTRACTS = ROOT / "contracts"

# Show first 20 contests alphabetically
all_dirs = sorted(d.name for d in RAW.iterdir() if d.is_dir())[:20]
print(f"=== Top-level c4_data layout ===")
for x in (RAW, AUDITS, REPORTS, CONTRACTS):
    print(f"  {x.name}: {len(list(x.iterdir()))} entries")
print()

print(f"=== First 20 contest dirs ===")
for cid in all_dirs:
    raw_dir = RAW / cid
    audit = AUDITS / f"{cid}.json"
    report = REPORTS / f"{cid}.md"
    contract_dir = CONTRACTS / cid

    raw_files = sorted(p.name for p in raw_dir.iterdir()) if raw_dir.exists() else []
    raw_data_dir = raw_dir / "data"
    raw_data_n = len(list(raw_data_dir.glob("*"))) if raw_data_dir.exists() else 0

    if contract_dir.exists():
        # What does knowdit expect: contracts/<id>/<file>.sol or contracts/<id>/src/<file>.sol ?
        sol_locations = []
        for p in contract_dir.rglob("*.sol"):
            sol_locations.append(str(p.relative_to(contract_dir)))
        contract_layout = "DIRECT" if any("/" not in s for s in sol_locations) else "NESTED(src/)"
    else:
        contract_layout = "MISSING"

    fm = {}
    if (raw_dir / "report.md").exists():
        text = (raw_dir / "report.md").read_text(encoding="utf-8", errors="ignore")
        # Parse frontmatter
        if text.startswith("---\n"):
            fm_text = text.split("\n", 2)[1]
            for line in fm_text.split("\n"):
                if line.startswith("---"):
                    break
                if ":" in line:
                    k, v = line.split(":", 1)
                    fm[k.strip()] = v.strip().strip('"')

    audit_meta = None
    if audit.exists():
        try:
            d = json.loads(audit.read_text(encoding="utf-8"))
            audit_meta = {k: type(v).__name__ for k, v in d.items() if k != "findings"}
        except Exception as e:
            audit_meta = f"ERROR: {e}"

    print(f"\n--- {cid} ---")
    print(f"  raw_reports: {len(raw_files)} files (data/: {raw_data_n} files)")
    print(f"  report.md: {'YES' if (raw_dir/'report.md').exists() else 'NO'}, contest#={fm.get('contest')}")
    print(f"  audits/{cid}.json: {'YES' if audit.exists() else 'NO'} | fields={audit_meta}")
    print(f"  reports/{cid}.md: {'YES' if report.exists() else 'NO'}")
    print(f"  contracts/{cid}/: {contract_layout}")