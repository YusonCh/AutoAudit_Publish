"""Smoke tests that do not touch the network.

Run with::

    python -m rag.crawler_c4.tests
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

project_root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(project_root))

from rag.crawler_c4.aggregate import C4Aggregator
from rag.crawler_c4.fetch import C4ContestFetcher
from rag.crawler_c4.schema import ContestRecord, FindingRecord
from rag.crawler_c4.state import C4IngestState, C4StateManager


def test_render_report(tmp: Path) -> Path:
    rec = ContestRecord(
        contest_id="2023-10-wildcat",
        title="Wildcat Finance",
        sponsor="wildcat",
        repo_url="https://github.com/code-423n4/2023-10-wildcat",
        findings_repo="https://github.com/code-423n4/2023-10-wildcat-findings",
        contracts=[
            {"path": "Market.sol", "content": "// SPDX-License-Identifier: AGPL-3.0\npragma solidity 0.8.20;\n"},
            {"path": "Vault.sol", "content": "// SPDX-License-Identifier: AGPL-3.0\npragma solidity 0.8.20;\n"},
        ],
        findings=[
            FindingRecord(
                contest_id="2023-10-wildcat",
                finding_id="H-01",
                severity="High",
                title="Reentrancy in withdraw()",
                body_md="## Impact\nLost funds.\n\n## POC\n```solidity\n// ...\n```",
                author="tester",
                url="https://github.com/code-423n4/2023-10-wildcat-findings/issues/1",
            ),
            FindingRecord(
                contest_id="2023-10-wildcat",
                finding_id="M-01",
                severity="Medium",
                title="Missing zero-address check",
                body_md="## Impact\nMinor.",
                author="alice",
            ),
        ],
    )

    agg = C4Aggregator(root=tmp, overwrite=True)
    stats = agg.write(rec)
    assert stats["n_contracts"] == 2
    assert stats["n_findings"] == 2

    audit = json.loads((tmp / "audits" / "2023-10-wildcat.json").read_text(encoding="utf-8"))
    assert audit["id"] == "2023-10-wildcat"
    assert audit["n_contracts"] == 2
    assert audit["findings"][0]["id"] == "H-01"

    report = (tmp / "reports" / "2023-10-wildcat.md").read_text(encoding="utf-8")
    assert "# Wildcat Finance" in report
    assert "### [H-01] Reentrancy in withdraw()" in report
    assert "### [M-01] Missing zero-address check" in report
    assert "**Severity:** High" in report
    # Severity order: High before Medium.
    assert report.index("H-01") < report.index("M-01")
    return tmp


def test_state_roundtrip(tmp: Path) -> None:
    sm = C4StateManager(tmp / "state.json")
    sm.mark_done("code4rena", ["2023-10-wildcat", "2024-02-ai-arena"])
    sm.update("code4rena", 2)
    loaded = sm.load()
    assert loaded["code4rena"].total_written == 2
    assert loaded["code4rena"].contest_ids == ["2023-10-wildcat", "2024-02-ai-arena"]


def test_finding_id_parsing() -> None:
    assert C4ContestFetcher._extract_finding_id("[H-01] Reentrancy", {}) == "H-01"
    assert C4ContestFetcher._extract_finding_id("H-12: Reentrancy", {}) == "H-12"
    assert C4ContestFetcher._extract_finding_id("Reentrancy (M-7)", {}) == "M-07"
    assert C4ContestFetcher._extract_finding_id("Some title", {"severity (3) High": "severity (3) High"}) == ""
    assert C4ContestFetcher._extract_finding_id("Foo", {"bug M-03": "bug M-03"}) == "M-03"


def test_severity_from_body() -> None:
    # Standard C4 finding body uses "## Impact" then "**Impact:** High" inside
    body1 = "## Impact\n**Impact:** High loss of funds\n\n## POC\n..."
    body2 = "## Severity\n**Severity:** Medium risk"
    body3 = "Risk: Low\n\n## Tooling"
    body4 = "no severity marker here at all"
    assert C4ContestFetcher._extract_severity_from_body(body1) == "High"
    assert C4ContestFetcher._extract_severity_from_body(body2) == "Medium"
    assert C4ContestFetcher._extract_severity_from_body(body3) == "Low"
    assert C4ContestFetcher._extract_severity_from_body(body4) == ""


def test_non_finding_filter() -> None:
    """Issues titled 'QA report by xxx' or 'Gas report by xxx' must be filtered out."""
    import re as _re

    nt = _re.compile(r"\b(qa\s*report|gas\s*report|analysis|low\s*quality)\b", _re.IGNORECASE)
    assert nt.search("QA report by trust1996")
    assert nt.search("Gas report by minhquanym")
    assert nt.search("Analysis by deliri4")
    # And actual finding titles must NOT match
    assert not nt.search("[H-01] Reentrancy in withdraw()")
    assert not nt.search("[M-12] Missing zero-address check")
    assert not nt.search("[S-03] Some Low finding")


def main() -> int:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        try:
            test_render_report(tmp)
            print("OK  render_report")
        except AssertionError as e:
            print(f"FAIL render_report: {e}")
            return 1

        try:
            test_state_roundtrip(tmp)
            print("OK  state_roundtrip")
        except AssertionError as e:
            print(f"FAIL state_roundtrip: {e}")
            return 1

        try:
            test_finding_id_parsing()
            print("OK  finding_id_parsing")
        except AssertionError as e:
            print(f"FAIL finding_id_parsing: {e}")
            return 1

        try:
            test_severity_from_body()
            print("OK  severity_from_body")
        except AssertionError as e:
            print(f"FAIL severity_from_body: {e}")
            return 1

        try:
            test_non_finding_filter()
            print("OK  non_finding_filter")
        except AssertionError as e:
            print(f"FAIL non_finding_filter: {e}")
            return 1

    print("\nAll c4_ingest smoke tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())