"""Batch-clone Code4rena reports and (separately) their audited contract repos.

Why this exists
---------------
On the user's machine, ``git clone https://github.com/...`` intermittently fails
with "Connection was reset" / "Could not connect to server" on
``github.com:443``. But ``curl https://codeload.github.com/...zip`` succeeds
(likely a CDN vs origin routing difference).

This script therefore downloads **zipball** for every contest's findings repo
and extracts it with Python's stdlib ``zipfile`` (faster and more reliable than
PowerShell's ``Expand-Archive`` on Windows).

Inputs / outputs
----------------
- Input : ``c4_data/_all_findings_repos.json`` (produced by ``list_repos.py``)
- Reports: ``c4_data/raw_reports/<id>/``        (one dir per contest)
- Contracts: ``c4_data/contracts/<id>/src/``    (audited Solidity source)

Usage
-----
    python -m rag.crawler_c4.clone_reports reports    # all 376 reports
    python -m rag.crawler_c4.clone_reports reports --limit 5
    python -m rag.crawler_c4.clone_reports contracts --limit 5
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

logger = logging.getLogger(__name__)

REPO_LIST = Path("c4_data/_all_findings_repos.json")
RAW_ROOT = Path("c4_data/raw_reports")
CONTRACTS_ROOT = Path("c4_data/contracts")
GITHUB_ORG = "code-423n4"
ZIP_URL = "https://codeload.github.com/{org}/{repo}/zip/refs/heads/{branch}"
DEFAULT_BRANCH = "main"
CURL_FALLBACK = ["curl.exe", "-sSL", "--max-time", "90"]


# ---------------------------------------------------------------------- #
# Generic zipball download                                               #
# ---------------------------------------------------------------------- #
def download_zipball(repo: str, dest: Path, branch: str = DEFAULT_BRANCH) -> bool:
    """Download a zipball via urllib (codeload CDN), extract, drop zip."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = ZIP_URL.format(org=GITHUB_ORG, repo=repo, branch=branch)
    zip_path = dest.with_suffix(".zip")

    # Try urllib first
    data = _urllib_get(url, timeout=90)
    if data is None:
        # Fall back to curl
        data = _curl_get(url, timeout=90)
    if data is None or len(data) < 1024:
        logger.warning("download too small/empty for %s (got %s bytes)", repo, len(data or b""))
        zip_path.unlink(missing_ok=True)
        return False
    zip_path.write_bytes(data)

    # Extract with Python zipfile (much faster than PowerShell's Expand-Archive)
    try:
        with zipfile.ZipFile(zip_path) as zf:
            members = zf.namelist()
            if not members:
                zip_path.unlink()
                return False
            top = members[0].split("/")[0]
            extract_to = dest.parent / f"_extract_{dest.name}"
            zf.extractall(extract_to)
            extracted = extract_to / top
            if not extracted.exists():
                logger.error("expected top dir %s not found in zip", top)
                shutil.rmtree(extract_to, ignore_errors=True)
                zip_path.unlink()
                return False
            if dest.exists():
                shutil.rmtree(dest)
            shutil.move(str(extracted), str(dest))
            shutil.rmtree(extract_to, ignore_errors=True)
    except zipfile.BadZipFile:
        logger.error("bad zip for %s", repo)
        zip_path.unlink()
        return False
    zip_path.unlink()
    return True


def _urllib_get(url: str, timeout: int) -> bytes | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.debug("urllib failed for %s: %s", url, exc)
        return None


def _curl_get(url: str, timeout: int) -> bytes | None:
    try:
        out = subprocess.check_output(
            [*CURL_FALLBACK, url], timeout=timeout, stderr=subprocess.DEVNULL
        )
        return out
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        logger.debug("curl failed for %s: %s", url, exc)
        return None


# ---------------------------------------------------------------------- #
# Reports                                                                #
# ---------------------------------------------------------------------- #
def clone_all_reports(limit: int | None = None, skip_existing: bool = True) -> dict:
    """Clone every findings repo from REPO_LIST into RAW_ROOT/<id>-findings/.

    Returns a stats dict.
    """
    repos = json.loads(REPO_LIST.read_text(encoding="utf-8"))
    if limit:
        repos = repos[:limit]
    n = len(repos)
    logger.info("cloning %d reports (limit=%s, skip_existing=%s)", n, limit, skip_existing)

    RAW_ROOT.mkdir(parents=True, exist_ok=True)
    ok = fail = skipped = 0
    failures: list[tuple[str, str]] = []
    started = time.time()
    for i, r in enumerate(repos, 1):
        name = r["name"]  # e.g. "2023-10-wildcat-findings"
        contest_id = name[: -len("-findings")]
        dst = RAW_ROOT / contest_id
        if skip_existing and (dst / "report.md").exists() and (dst / "data").exists():
            skipped += 1
            continue
        if download_zipball(name, dst):
            ok += 1
            logger.info("[%d/%d] OK   %s", i, n, contest_id)
        else:
            fail += 1
            failures.append((contest_id, "download failed"))
            logger.warning("[%d/%d] FAIL %s", i, n, contest_id)
        # polite delay
        time.sleep(0.3)
    elapsed = time.time() - started
    return {
        "ok": ok,
        "failed": fail,
        "skipped": skipped,
        "total": n,
        "elapsed_sec": round(elapsed, 1),
        "failures": failures,
    }


# ---------------------------------------------------------------------- #
# Audited contract source                                                #
# ---------------------------------------------------------------------- #
_GH_REPO_RE = re.compile(
    r"https?://github\.com/(?P<org>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
)


def extract_audited_repo(report_dir: Path) -> str | None:
    """Best-effort: find the audited project's GitHub URL in a cloned report.

    Heuristics (in priority order):
      0. **C4 codebase mirror**: ``https://github.com/code-423n4/<id>`` —
         C4 hosts a copy of the audited source as a sibling repo of
         ``<id>-findings``. We prefer this because it's the *exact* commit
         the wardens audited (frozen at contest start). This URL appears
         many times in the report.
      1. ``report.md`` frontmatter ``repo``/``audited_repo``/``codebase`` key
      2. ``report.md`` '## Scope'/'## Repository' section first non-C4 link
      3. First non-C4 github.com link anywhere in report.md
      4. README.md first non-C4 github.com link
    """
    contest_id = report_dir.name
    report = report_dir / "report.md"
    text = ""
    if report.exists():
        text = report.read_text(encoding="utf-8", errors="ignore")
    elif (report_dir / "README.md").exists():
        text = (report_dir / "README.md").read_text(encoding="utf-8", errors="ignore")
    if not text:
        return None

    # 0) C4 codebase mirror (most reliable)
    mirror = f"https://github.com/{GITHUB_ORG}/{contest_id}"
    if mirror in text:
        return mirror

    # 1) frontmatter
    for key in ("repo", "audited_repo", "codebase"):
        m = re.search(
            rf'^\s*{key}\s*:\s*"?https?://([^"\s]+)"?',
            text[:2000],
            re.MULTILINE,
        )
        if m:
            full = m.group(0).split(":", 1)[1].strip().strip('"')
            if "github.com" in full:
                return full.rstrip("/")

    # 2) Scope/Repository section
    for header in ("Scope", "Repository", "Repositories", "Codebase", "Audit Scope"):
        m = re.search(
            rf"^#+\s*{re.escape(header)}\s*$.*?(?=^##\s|\Z)",
            text,
            re.MULTILINE | re.DOTALL | re.IGNORECASE,
        )
        if m:
            section = m.group(0)
            for hit in _GH_REPO_RE.finditer(section):
                url = hit.group(0)
                if "code-423n4" in url or "code4rena" in url:
                    continue
                return url.rstrip("/")

    # 3) First external github link in whole report.md
    for hit in _GH_REPO_RE.finditer(text):
        url = hit.group(0)
        if "code-423n4" in url or "code4rena" in url or "github.com/code4rena" in url:
            continue
        return url.rstrip("/")

    # 4) README.md
    readme = report_dir / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8", errors="ignore")
        for hit in _GH_REPO_RE.finditer(text):
            url = hit.group(0)
            if "code-423n4" in url or "code4rena" in url or "github.com/code4rena" in url:
                continue
            return url.rstrip("/")
    return None


def clone_contracts_for(contest_id: str, force: bool = False) -> dict:
    """Clone the audited contract source for one contest_id."""
    report_dir = RAW_ROOT / contest_id
    if not report_dir.exists():
        return {"contest_id": contest_id, "skipped": "no report cloned"}
    contracts_dir = CONTRACTS_ROOT / contest_id / "src"
    if not force and contracts_dir.exists() and any(contracts_dir.rglob("*.sol")):
        return {"contest_id": contest_id, "skipped": "already cloned"}
    url = extract_audited_repo(report_dir)
    if not url:
        return {"contest_id": contest_id, "skipped": "no audited repo url found"}
    # Parse org/repo
    m = _GH_REPO_RE.search(url)
    if not m:
        return {"contest_id": contest_id, "skipped": f"bad url {url}"}
    org, repo = m.group("org"), m.group("repo")
    zip_url = f"https://codeload.github.com/{org}/{repo}/zip/refs/heads/main"
    zip_path = CONTRACTS_ROOT / contest_id / "_src.zip"
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    data = _urllib_get(zip_url, timeout=120) or _curl_get(zip_url, timeout=120)
    if not data or len(data) < 1024:
        zip_path.unlink(missing_ok=True)
        return {"contest_id": contest_id, "skipped": f"download failed ({len(data or b'')}b)"}
    zip_path.write_bytes(data)
    # Filter to only meaningful paths: contracts/, src/, test/ directories
    # (skips discord-export, bot-report, etc.)
    _MEANINGFUL_DIR_RE = re.compile(
        r"^[^/]+/(?:contracts|src|test|tests|script|scripts|libraries|interfaces)/",
        re.IGNORECASE,
    )

    # 1) Strategy: extract only .sol files (handles huge repos like renzo 27MB)
    sol_files: list[tuple[str, bytes]] = []
    skipped_count = 0
    with zipfile.ZipFile(zip_path) as zf:
        members = zf.namelist()
        if not members:
            zip_path.unlink()
            return {"contest_id": contest_id, "skipped": "empty zip"}
        top = members[0].split("/")[0]
        extract_to = CONTRACTS_ROOT / contest_id / "_extract"
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = info.filename[len(top) + 1 :]
            if not rel:
                continue
            # Only keep .sol under sensible dirs OR at repo root
            if rel.endswith(".sol"):
                if _MEANINGFUL_DIR_RE.match(info.filename) or "/" not in rel:
                    sol_files.append((rel, zf.read(info)))
                else:
                    skipped_count += 1
            elif rel.endswith(".sol") is False and "/" not in rel and rel in {
                "foundry.toml", "hardhat.config.ts", "hardhat.config.js",
                "remappings.txt", "package.json",
            }:
                # Keep a few config files (also useful for context)
                pass
    if not sol_files:
        zip_path.unlink()
        shutil.rmtree(extract_to, ignore_errors=True)
        return {"contest_id": contest_id, "skipped": "no .sol found"}
    if contracts_dir.exists():
        shutil.rmtree(contracts_dir)
    contracts_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in sol_files:
        out = contracts_dir / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(content)
    shutil.rmtree(extract_to, ignore_errors=True)
    zip_path.unlink(missing_ok=True)
    sol_count = sum(1 for _ in contracts_dir.rglob("*.sol"))
    return {"contest_id": contest_id, "url": url, "sol_count": sol_count}


def clone_all_contracts(limit: int | None = None) -> dict:
    """Iterate over cloned report dirs and try to clone their audited contracts."""
    if not RAW_ROOT.exists():
        return {"error": "raw_reports does not exist - run reports first"}
    contest_ids = sorted(p.name for p in RAW_ROOT.iterdir() if p.is_dir())
    if limit:
        contest_ids = contest_ids[:limit]
    ok = fail = skipped = 0
    failures: list[dict] = []
    for cid in contest_ids:
        r = clone_contracts_for(cid)
        if "sol_count" in r:
            ok += 1
            logger.info("contracts OK   %-30s sol=%d url=%s", cid, r["sol_count"], r.get("url"))
        else:
            skipped += 1
            if "url" in r:
                fail += 1
                failures.append(r)
                logger.warning("contracts FAIL %-30s %s", cid, r)
            else:
                logger.debug("contracts skip %-30s %s", cid, r.get("skipped"))
    return {"ok": ok, "skipped": skipped, "failed": fail, "failures": failures}


# ---------------------------------------------------------------------- #
# CLI                                                                    #
# ---------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("reports", help="clone all C4 findings repos")
    p1.add_argument("--limit", type=int, default=None)
    p1.add_argument("--no-skip-existing", action="store_true")

    p2 = sub.add_parser("contracts", help="clone audited contract sources")
    p2.add_argument("--limit", type=int, default=None)
    p2.add_argument("--force", action="store_true")

    p3 = sub.add_parser("scan-repo", help="show what extract_audited_repo would find")
    p3.add_argument("contest_id")

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.cmd == "reports":
        stats = clone_all_reports(args.limit, skip_existing=not args.no_skip_existing)
        print(json.dumps(stats, indent=2))
        return 0 if stats["failed"] == 0 else 1
    if args.cmd == "contracts":
        stats = clone_all_contracts(args.limit)
        print(json.dumps(stats, indent=2))
        return 0
    if args.cmd == "scan-repo":
        url = extract_audited_repo(RAW_ROOT / args.contest_id)
        print(f"contest: {args.contest_id}\nurl    : {url}")
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
