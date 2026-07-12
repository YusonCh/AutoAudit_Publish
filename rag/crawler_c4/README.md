# This module is used to crawl the CodeRena open-source dataset and analyze reports
# `rag/crawler_c4` — Code4rena → knowdit KG ingester

Crawl public Code4rena contests and lay them out in the directory structure
[knowdit's `learn c4`](../../docs/knowdit-kg-replication.md) expects.

## What it does

```
c4_data/
├── audits/<id>.json          ← contest metadata + finding index
├── contracts/<id>/<file>.sol ← Solidity sources (from Web3Bugs mirror)
└── reports/<id>.md           ← one consolidated markdown report
```

Per-contest we pull:

- **Issues** from `code-423n4/<id>-findings` (the canonical C4 repo) → these are
  the audit findings with full markdown body (Impact, POC, Tools Used).
- **Solidity sources** from [`ZhangZhuoSJTU/Web3Bugs`](https://github.com/ZhangZhuoSJTU/Web3Bugs)
  (`contracts/<id>/*.sol`) — this is the same curated mirror used by the
  Web3Bugs ICSE'23 paper. Code4rena itself does **not** host the audited
  contracts on GitHub, so we cannot source .sol files directly from C4.
- **Aggregated markdown** from the same Web3Bugs mirror (`reports/<id>.md`)
  as a fallback if a contest has no C4 issue tracker (rare).

## Layout in this package

| File | Purpose |
|------|---------|
| `schema.py` | Dataclasses (`ContestRecord`, `FindingRecord`), constants |
| `http_client.py` | `GithubClient` — thin requests wrapper, auth + rate limit |
| `fetch.py` | `C4ContestFetcher` — discovery + contract/finding/report fetchers |
| `aggregate.py` | `C4Aggregator` — materialises records onto disk |
| `state.py` | `C4StateManager` — incremental, mirror of `rag/crawler/incremental_manager.py` |
| `cli.py` | argparse CLI entry point |
| `tests/__init__.py` | Offline smoke tests (no network) |

## Usage

### 1. List what is available

```bash
python -m rag.crawler_c4 discover --token ghp_xxx
# or without token (60 req/h):
python -m rag.crawler_c4 discover --limit 100
```

### 2. Fetch a small batch (smoke test)

```bash
python -m rag.crawler_c4 fetch \
    --token ghp_xxx \
    --max 3 \
    --root ./c4_data
```

Expect output similar to:

```
Fetching 3 contest(s) → ./c4_data
  [2023-10-wildcat]       contracts= 28 findings= 16 OK
  [2024-02-ai-arena]      contracts= 41 findings= 24 OK
  [2023-07-basin]         contracts= 12 findings=  9 OK
==================================================
Done. Wrote: 3, Errors: 0, Total done: 3
```

### 3. Full run

```bash
python -m rag.crawler_c4 fetch --token ghp_xxx --delay 0.2
```

With a token the rate limit is **5000 req/h**; Web3Bugs has ~70 contest
directories today so the full set runs in well under an hour.

### 4. Re-run / refresh

```bash
python -m rag.crawler_c4 fetch --token ghp_xxx --overwrite --contest 2023-10-wildcat
```

### 5. Hand back to knowdit

```bash
cargo run --release --bin knowdit -- learn c4 \
    --c4-dir ./c4_data \
    --database-url sqlite://./knowdit-kg.sqlite \
    --c4-ids 2023-10-wildcat --link --limit 5
```

## Notes & caveats

- **No token ⇒ 60 req/h.** Without a `GITHUB_TOKEN`/`--token` the unauthenticated
  limit applies and a full run can take 4-6 hours (each contest = ~5-10 requests).
- **Web3Bugs drift.** We use `main` as the default ref; pin `--ref` if you need a
  reproducible dataset (currently no CLI flag — patch `http_client.list_tree` if
  you need it).
- **Severity labels on C4** look like `severity (3) High`. The fetcher maps these
  to Knowdit's `VulnerabilityCategory` strings (High/Medium/Low/Informational/Gas).
- **Empty contracts.** Some contests predate the Web3Bugs mirror. We log a
  warning and skip them; use `--only-with-contracts` (TODO) or run with
  `--contest` to be explicit.
- **Source code origin.** Code4rena only publishes findings, not audited source.
  When you see a citation like *"contracts from Web3Bugs"* in a downstream KG
  node, that is intentional.

## Tests

```bash
python -m rag.crawler_c4.tests
```

Runs three offline tests covering report rendering, state roundtrip, and
finding-ID parsing. No network required.