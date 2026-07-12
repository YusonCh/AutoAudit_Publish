# 完整爬取脚本 - 爬取所有 DeFiHackLabs 案例
import sys
sys.stdout.reconfigure(encoding='utf-8')

import os
import json
import time
from pathlib import Path
from rag.crawler.fetchers import DeFiHackLabsFetcher
from rag.crawler.checkers import CrawlerStateManager

TOKEN = os.environ.get("GITHUB_TOKEN", "")
if not TOKEN:
    print("Error: Please set the GITHUB_TOKEN environment variable")
    sys.exit(1)

OUTPUT_DIR = Path(__file__).parent / "data"

# Delete the status file and start again
state_file = Path(__file__).parent / "crawler_state.json"
if state_file.exists():
    state_file.unlink()
    print("The status file has been deleted, and all data will be re-crawled")

# Empty the data directory
if OUTPUT_DIR.exists():
    for f in OUTPUT_DIR.glob("*.json"):
        f.unlink()
    print(f"The {OUTPUT_DIR} directory has been emptied")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

print("="*60)
print("Start crawling all DeFiHackLabs")
print("="*60)

fetcher = DeFiHackLabsFetcher(token=TOKEN)
state_mgr = CrawlerStateManager()

start_time = time.time()
count = 0
skipped = 0

for record in fetcher.fetch(max_items=0):  # 0 = all
    # Check if it already exists
    output_file = OUTPUT_DIR / f"{record.id}.json"

    if output_file.exists():
        skipped += 1
        print(f"  [{count}] Skip (exists): {record.id}")
        continue

    # Build the output JSON
    output_data = {
        "id": record.id,
        "slug": record.slug,
        "vuln_type": record.vuln_type,
        "protocol_name": record.protocol_name,
        "attack_date": record.attack_date,
        "tags": record.tags,
        "attack_primitives": record.attack_primitives,
        "aliases": record.aliases,
        "description": record.description,
        "poc_template": record.poc_template,
        "metadata": record.metadata,
    }

    # Save the file
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(output_data, f, ensure_ascii=False, indent=2)

    # Update the status
    state_mgr.add_crawled_ids("DeFiHackLabs", [record.id])

    count += 1
    if count % 10 == 0:
        elapsed = time.time() - start_time
        print(f"\n Progress: Saved {count} files, skipped {skipped} files, time elapsed: {elapsed:.1f}s")
        print(f"  Estimated remaining time: {elapsed/count * (698-count):.0f}s")

print(f"\n{'='*60}")
print(f"Completed! Saved {count} files")
print(f"Skipped {skipped} files (already exist)")
print(f"Total time: {time.time() - start_time:.1f}s")
print(f"Output directory: {OUTPUT_DIR}")
print(f"{'='*60}")
