"""
Detectability. cli. py - Production level entry, can analyze any contract by simply changing the CODE variable
Usage:
python rag/detector_cli.py
All configurations are located in the CONFIG area below, and the core only changes the CODE variable.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

# ── CONFIG ──────────────────────────────────────────────────────────────────
CODE = r"""
pragma solidity ^0.4.24;

contract DeprecatedSimple {

    // Do everything that's deprecated, then commit suicide.

    function useDeprecated() public constant {

        bytes32 blockhash = block.blockhash(0);
        bytes32 hashofhash = sha3(blockhash);

        uint gas = msg.gas;

        if (gas == 0) {
            throw;
        }

        address(this).callcode();

        var a = [1,2,3];

        var (x, y, z) = (false, "test", 0);

        suicide(address(0));
    }

    function () public {}

}
"""

TOP_K = 5
USE_LLM=False # True=LLM semantic analysis (more accurate but slower), False=pure rules (fast)
OUTPUT_JSON=False # True=JSON output, False=formatted text output
# ────────────────────────────────────────────────────────────────────────────


def _indent(text: str, prefix: str = "        ") -> str:
    return "\n".join(prefix + line for line in text.split("\n"))


def run(contract_code: str, top_k: int = 5, use_llm: bool = False,
        output_json: bool = False) -> dict:
    """
    Analyze a Solidity contract code and return a complete report.
    parameter
    ----
    Contract_comde: str - Solidity contract source code
    Top_k: int - Maximum number of returned results (default 5)
    Use_1lm: boolean - Enable LLM semantic analysis (default False)
    Output JSON: boolean - Whether to output in JSON format (default False)
    return
    ----
    dict， Structure:
    {
    "success": True/False,
    "elapsed_seconds": float,
    "code_analysis": { ... },
    "detected_vulnerabilities": [ ... ], ← Each one contains a poc_template
    "similar_cases": [ ... ], ← Each one contains a poc_template
    "summary": { ... },
    "recommendations": [ ... ],
    "raw_retrieval_results": [ ... ],
    }
    When an error occurs:
    {
    "success": False,
    'error': 'Error message',
    "elapsed_seconds": float,
    }
    """
    sys.path.insert(0, str(Path(__file__).parent.parent))

    t0 = time.perf_counter()
    try:
        from rag.vuln_detector import detect
        report = detect(contract_code, top_k=top_k, use_llm=use_llm)
    except Exception as e:
        return {
            "success": False,
            "error": f"{type(e).__name__}: {e}",
            "elapsed_seconds": round(time.perf_counter() - t0, 3),
        }

    report["success"] = True
    report["elapsed_seconds"] = round(time.perf_counter() - t0, 3)
    return report


def _format_text(report: dict) -> str:
    lines: list[str] = []
    sep = "=" * 72
    sub = "-" * 72

    if not report.get("success", False):
        return f"[ERROR] {report.get('error', 'unknown error')} (took {report.get('elapsed_seconds', 0):.3f}s)"

    elapsed = report.get("elapsed_seconds", 0)
    summary = report.get("summary", {})

    lines.append(sep)
    lines.append("  AutoAudit — Vulnerability Detection Report")
    lines.append(sep)
    lines.append(f"  Time: {elapsed:.3f}s | Success: True")
    lines.append(f"  Verdict: {summary.get('risk_level', 'UNKNOWN')} — {summary.get('verdict', '')}")
    lines.append(
        f"  Issues: CRITICAL={summary.get('critical_count', 0)} "
        f"| HIGH={summary.get('high_count', 0)} "
        f"| MEDIUM={summary.get('medium_count', 0)} "
        f"| LOW={summary.get('low_count', 0)}"
    )

    code_analysis = report.get("code_analysis", {})
    lines.append(f"\n{sub}")
    lines.append("  Code Analysis")
    lines.append(sub)
    lines.append(f"  Risk score  : {code_analysis.get('risk_score', 0):.3f}")
    lines.append(f"  Categories  : {', '.join(code_analysis.get('categories', [])) or 'None'}")
    lines.append(f"  Patterns    : {len(code_analysis.get('patterns', []))} detected")
    for issue in code_analysis.get("detected_issues", [])[:10]:
        lines.append(f"    {issue}")

    vulns = report.get("detected_vulnerabilities", [])
    lines.append(f"\n{sub}")
    lines.append(f"  Detected Vulnerabilities ({len(vulns)} found)")
    lines.append(sub)
    if not vulns:
        lines.append("  (none)")
    for i, v in enumerate(vulns, 1):
        poc = v.get("poc_template", "")
        poc_hint = f" | poc_template: {len(poc)} chars" if poc else " | poc_template: (empty)"
        lines.append(
            f"\n  [{i}] [{v.get('severity', '?')}] {v.get('vuln_type', '?')} "
            f"| confidence={v.get('confidence', 0):.4f}{poc_hint}"
        )
        lines.append(f"      Category : {v.get('primary_category', '')}")
        lines.append(f"      Protocol : {v.get('source_protocol', 'N/A')}")
        desc = (v.get("description") or "")[:200]
        if desc:
            lines.append(f"      Desc     : {desc}")
        if v.get("mitigation"):
            lines.append(f"      Mitigation: {v['mitigation'][:150]}")
        if v.get("matched_signatures"):
            lines.append(f"      Signatures: {', '.join(v['matched_signatures'][:5])}")
        if poc:
            lines.append("      poc_template:")
            lines.append(_indent(poc, "        "))

    similar = report.get("similar_cases", [])
    lines.append(f"\n{sub}")
    lines.append(f"  Similar Cases ({len(similar)} found)")
    lines.append(sub)
    if not similar:
        lines.append("  (none)")
    for i, s in enumerate(similar, 1):
        poc = s.get("poc_template", "")
        poc_hint = f" | poc_template: {len(poc)} chars" if poc else " | poc_template: (empty)"
        lines.append(
            f"\n  [{i}] {s.get('source_protocol', '')} | {s.get('vuln_type', '')} "
            f"| score={s.get('similarity_score', 0):.4f}{poc_hint}"
        )
        desc = (s.get("description") or "")[:150]
        if desc:
            lines.append(f"      Desc: {desc}")
        if poc:
            lines.append("      poc_template:")
            lines.append(_indent(poc, "        "))

    recs = report.get("recommendations", [])
    lines.append(f"\n{sub}")
    lines.append("  Recommendations")
    lines.append(sub)
    if not recs:
        lines.append("  (none)")
    for i, r in enumerate(recs, 1):
        lines.append(f"\n  {i}. [{r.get('severity', '?')}] {r.get('title', '')}")
        lines.append(f"     {r.get('body', '')}")

    lines.append(f"\n{sep}")
    lines.append(f"  Total elapsed: {elapsed:.3f}s")
    return "\n".join(lines)


if __name__ == "__main__":
    print(f"\n{'='*72}")
    print(f"  Analyzing contract... (use_llm={USE_LLM}, top_k={TOP_K})")
    print(f"{'='*72}\n")

    result = run(CODE, top_k=TOP_K, use_llm=USE_LLM, output_json=OUTPUT_JSON)

    if OUTPUT_JSON:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(_format_text(result))
