"""Code4rena → knowdit KG ingester.

This package crawls public Code4rena contest audit data and lays it out in the
directory layout expected by the Knowdit knowledge-graph builder:

    c4_data/
        audits/<contest_id>.json      # contest metadata
        contracts/<contest_id>/**/*.sol   # Solidity source files
        reports/<contest_id>.md       # consolidated markdown audit report

The implementation has two entry points:

* ``fetch.py``  - downloads source trees & individual findings
* ``aggregate.py`` - merges per-finding markdown into one report.md and emits audits/<id>.json
* ``cli.py`` - end-to-end runner with incremental state, mirroring rag/crawler
"""

from .fetch import C4ContestFetcher, ContestRecord
from .aggregate import C4Aggregator

__all__ = ["C4ContestFetcher", "ContestRecord", "C4Aggregator"]