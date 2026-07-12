"""CLI for the Code4rena → knowdit KG ingester.

Examples
--------
List every contest mirrored on Web3Bugs::

    python -m rag.crawler_c4.cli discover --token github_pat_xxx

Fetch + write the top 5 contests with contracts::

    python -m rag.crawler_c4.cli fetch --token github_pat_xxx --max 5 \\
        --root ./c4_data

Re-run on contests 2023-10-wildcat and 2024-02-ai-arena::

    python -m rag.crawler_c4.cli fetch --token github_pat_xxx \\
        --contest 2023-10-wildcat --contest 2024-02-ai-arena

Show status::

    python -m rag.crawler_c4.cli status
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

# Allow ``python -m rag.crawler_c4.cli`` to run from anywhere.
project_root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(project_root))

from rag.crawler_c4.aggregate import C4Aggregator  # noqa: E402
from rag.crawler_c4.fetch import C4ContestFetcher  # noqa: E402
from rag.crawler_c4.state import C4StateManager  # noqa: E402

DEFAULT_ROOT = project_root / "c4_data"
DEFAULT_STATE = project_root / "c4_data" / "ingest_state.json"


def _resolve_token(arg_token: str | None) -> str | None:
    """Token resolution order: --token > $GITHUB_TOKEN > ./.env (KEY=VALUE lines).

    We never log the resolved token.
    """
    if arg_token:
        return arg_token
    env_token = os.environ.get("GITHUB_TOKEN")
    if env_token:
        return env_token
    env_file = project_root / ".env"
    if env_file.exists():
        for raw in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "GITHUB_TOKEN" and v.strip():
                return v.strip()
    return None


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def cmd_discover(args: argparse.Namespace) -> int:
    token = _resolve_token(args.token)
    if token:
        print("(using GitHub token, authenticated)")
    else:
        print("(no GitHub token found - 60 req/h limit)")
    fetcher = C4ContestFetcher(token=token)
    ids = list(fetcher.iter_contest_ids_from_web3bugs())
    print(f"Discovered {len(ids)} contest(s) on Web3Bugs:")
    for cid in ids[: args.limit]:
        print(f"  - {cid}")
    if len(ids) > args.limit:
        print(f"  ... ({len(ids) - args.limit} more)")
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    _setup_logging(args.verbose)
    root = Path(args.root)
    root.mkdir(parents=True, exist_ok=True)
    state = C4StateManager(Path(args.state))
    done = state.get_done_set("code4rena")

    token = _resolve_token(args.token)
    if token:
        print("(using GitHub token, authenticated)")
    else:
        print("(no GitHub token found - 60 req/h limit)")

    fetcher = C4ContestFetcher(token=token, rate_limit_delay=args.delay)
    aggregator = C4Aggregator(root=root, overwrite=args.overwrite)

    # Resolve contest list.
    if args.contest:
        contest_ids = list(args.contest)
    else:
        contest_ids = list(fetcher.iter_contest_ids_from_web3bugs())

    # Filter already-done unless --overwrite
    if not args.overwrite:
        before = len(contest_ids)
        contest_ids = [c for c in contest_ids if c not in done]
        skipped = before - len(contest_ids)
        print(f"Skipping {skipped} already-ingested contest(s) (use --overwrite to redo).")

    if args.max:
        contest_ids = contest_ids[: args.max]
    if not contest_ids:
        print("Nothing to fetch.")
        return 0

    print(f"Fetching {len(contest_ids)} contest(s) → {root}")
    written = 0
    errors = 0
    for cid in contest_ids:
        try:
            record = fetcher.fetch_contest(cid)
            if args.dry_run:
                sev_breakdown = {}
                for f in record.findings:
                    sev_breakdown[f.severity] = sev_breakdown.get(f.severity, 0) + 1
                print(
                    f"  [{cid}] DRY-RUN contracts={record.contracts_count} "
                    f"findings={record.findings_count} severity={sev_breakdown}"
                )
                continue
            stats = aggregator.write(record)
            print(
                f"  [{cid}] contracts={stats['n_contracts']:>3} "
                f"findings={stats['n_findings']:>3} "
                f"{'SKIPPED' if stats['skipped'] else 'OK'}"
            )
            if not stats["skipped"]:
                state.mark_done("code4rena", [cid])
                written += 1
            if args.show_report > 0 and not stats["skipped"]:
                rpt = Path(stats["report_path"])
                print(f"    --- reports/{cid}.md (first {args.show_report} lines) ---")
                for i, line in enumerate(rpt.read_text(encoding="utf-8").splitlines()[: args.show_report]):
                    print(f"    {i+1:>3}| {line}")
                print("    --- end preview ---")
        except Exception as exc:  # noqa: BLE001
            errors += 1
            print(f"  [{cid}] ERROR: {exc}")
            state.update("code4rena", 0, error=str(exc))

    if args.dry_run:
        print("Dry run complete - nothing written.")
        return 0

    state.update("code4rena", written)
    print("=" * 50)
    print(f"Done. Wrote: {written}, Errors: {errors}, Total done: {len(state.get_done_set('code4rena'))}")
    return 0 if errors == 0 else 1


def cmd_status(args: argparse.Namespace) -> int:
    state = C4StateManager(Path(args.state))
    states = state.load()
    if not states:
        print("No state file found at", args.state)
        return 0
    for src, st in states.items():
        print(f"[{src}] last_run={st.last_run} total_written={st.total_written}")
        print(f"  last_count={st.last_count} failed_attempts={st.failed_attempts}")
        print(f"  contest_ids ({len(st.contest_ids)}):")
        for cid in st.contest_ids[: args.limit]:
            print(f"    - {cid}")
        if len(st.contest_ids) > args.limit:
            print(f"    ... ({len(st.contest_ids) - args.limit} more)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rag.crawler_c4",
        description="Crawl Code4rena public contests into the Knowdit KG layout.",
    )
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="Output root (default: ./c4_data)")
    parser.add_argument(
        "--state", default=str(DEFAULT_STATE), help="Path to state JSON (default: ./c4_data/ingest_state.json)"
    )
    parser.add_argument("--token", default=None, help="GitHub token (raises rate limit to 5000/h)")
    parser.add_argument("--delay", type=float, default=0.4, help="Per-request delay in seconds")
    parser.add_argument("--verbose", "-v", action="store_true")

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_discover = sub.add_parser("discover", help="List contest ids available on Web3Bugs")
    p_discover.add_argument("--limit", type=int, default=50, help="How many ids to print")
    p_discover.set_defaults(func=cmd_discover)

    p_fetch = sub.add_parser("fetch", help="Fetch + write contests")
    p_fetch.add_argument("--max", type=int, default=0, help="Maximum number of contests (0 = all)")
    p_fetch.add_argument(
        "--contest",
        action="append",
        default=None,
        help="Explicit contest id (repeatable). If omitted, all Web3Bugs contests are processed.",
    )
    p_fetch.add_argument(
        "--overwrite", action="store_true", help="Re-fetch and overwrite even if already on disk"
    )
    p_fetch.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch into memory but do NOT write to disk. Prints summary only.",
    )
    p_fetch.add_argument(
        "--show-report",
        type=int,
        default=0,
        metavar="N",
        help="After writing, print the first N lines of reports/<id>.md for inspection (0=off).",
    )
    p_fetch.set_defaults(func=cmd_fetch)

    p_status = sub.add_parser("status", help="Show ingestion state")
    p_status.add_argument("--limit", type=int, default=20)
    p_status.set_defaults(func=cmd_status)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())