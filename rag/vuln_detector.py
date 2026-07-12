"""
vuln_detector.py

End-to-end vulnerability detection pipeline for user-supplied Solidity code.

Pipeline:
    1. Parse Solidity code → extract semantic patterns (code_parser)
    2. Retrieve similar POCs from RAG knowledge base (hybrid_search)
    3. Generate structured detection report

Public API
----------
    detect(source_code: str, top_k: int = 5) -> dict
        Main entry point. Returns a full detection report.

    detect_quick(source_code: str) -> list[str]
        Convenience: returns a list of concise vulnerability warnings.

    format_report(report: dict) -> str
        Pretty-print a detection report.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

# Ensure rag/ is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

from rag.code_parser import extract_patterns, explain_vulnerability
from rag.hybrid_search import search, _detect_record_categories

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MIN_CONFIDENCE = 0.30       # Minimum hybrid score to include in report
HIGH_CONFIDENCE = 0.60      # Score threshold for "high confidence" badge

VULN_SEVERITY_LABELS: dict[str, str] = {
    "reentrancy": "HIGH",
    "flashloan": "HIGH",
    "oracle_manipulation": "HIGH",
    "access_control": "MEDIUM",
    "arithmetic": "MEDIUM",
    "initialization": "HIGH",
    "delegatecall": "HIGH",
    "selfdestruct": "CRITICAL",
    "randomness": "MEDIUM",
    "nft": "MEDIUM",
    "encoding": "MEDIUM",
    "pause": "LOW",
}

# ---------------------------------------------------------------------------
# Report construction
# ---------------------------------------------------------------------------

def _build_summary(report: dict) -> dict:
    """Derive executive summary fields from the full report."""
    vulns = report["detected_vulnerabilities"]
    severities = [v["severity"] for v in vulns]

    critical = [v for v in vulns if v["severity"] == "CRITICAL"]
    high = [v for v in vulns if v["severity"] == "HIGH"]
    medium = [v for v in vulns if v["severity"] == "MEDIUM"]
    low = [v for v in vulns if v["severity"] == "LOW"]

    if critical:
        verdict = "CRITICAL — Immediate action required"
        risk_level = "CRITICAL"
    elif high:
        n = len(high)
        verdict = f"HIGH RISK — {n} serious vulnerability type(s) detected"
        risk_level = "HIGH"
    elif medium:
        n = len(medium)
        verdict = f"MEDIUM RISK — {n} potential issue(s) found"
        risk_level = "MEDIUM"
    elif low:
        verdict = "LOW RISK — Minor concerns detected"
        risk_level = "LOW"
    else:
        verdict = "LOW RISK — No obvious vulnerabilities detected"
        risk_level = "LOW"

    report["summary"] = {
        "verdict": verdict,
        "risk_level": risk_level,
        "total_vulnerabilities": len(vulns),
        "critical_count": len(critical),
        "high_count": len(high),
        "medium_count": len(medium),
        "low_count": len(low),
        "top_vuln_type": vulns[0]["vuln_type"] if vulns else "None",
        "top_confidence": vulns[0]["confidence"] if vulns else 0.0,
    }
    return report


def _build_recommendations(report: dict) -> list[dict[str, str]]:
    """Derive actionable recommendations from detected issues."""
    vulns = report["detected_vulnerabilities"]
    categories = report["code_analysis"]["categories"]
    recs: list[dict[str, str]] = []

    seen: set[str] = set()

    def add_rec(severity: str, title: str, body: str, category: str) -> None:
        key = f"{severity}:{title}"
        if key not in seen:
            seen.add(key)
            recs.append({
                "severity": severity,
                "title": title,
                "body": body,
                "category": category,
            })

    if "reentrancy" in categories:
        add_rec("HIGH",
            "Apply Checks-Effects-Interactions (CEI) pattern",
            "Move all state updates BEFORE any external call. "
            "Use OpenZeppelin ReentrancyGuard on all functions that make external calls.",
            "reentrancy")
        add_rec("HIGH",
            "Use safe transfer methods",
            "Prefer `payable(addr).transfer(amount)` over `addr.call{value:amt}("")` "
            "since transfer reverts on failure and limits gas.",
            "reentrancy")

    if "oracle_manipulation" in categories:
        add_rec("HIGH",
            "Add Chainlink staleness validation",
            "Check answeredInRound >= roundId AND updatedAt is recent (e.g., within 3 hours). "
            "Reject stale prices. Use TWAP (time-weighted average price) over spot price.",
            "oracle_manipulation")
        add_rec("HIGH",
            "Validate price with multiple independent sources",
            "Use at least 2 or 3 oracle sources. Flag if prices diverge beyond a threshold.",
            "oracle_manipulation")

    if "flashloan" in categories:
        add_rec("HIGH",
            "Add price sanity checks",
            "Validate that the price hasn't moved more than X% from a reference value. "
            "Consider using a TWAP over a time window instead of spot price.",
            "flashloan")
        add_rec("MEDIUM",
            "Consider time-delayed actions",
            "For large value operations, consider a time-lock or delay between "
            "state-affecting actions to limit flashloan impact.",
            "flashloan")

    if "access_control" in categories:
        add_rec("MEDIUM",
            "Review all access control points",
            "Ensure every state-changing function has proper authorization checks. "
            "Prefer OpenZeppelin's AccessControl over custom modifiers.",
            "access_control")

    if "tx-origin-usage" in report["code_analysis"]["risk_sigs"]:
        add_rec("HIGH",
            "Replace tx.origin with msg.sender",
            "tx.origin is vulnerable to phishing attacks. "
            "Use msg.sender for authorization. If you need to exclude contracts, "
            "check extcodesize of msg.sender directly rather than using tx.origin.",
            "access_control")

    if "arithmetic" in categories:
        add_rec("MEDIUM",
            "Verify Solidity version",
            "If using Solidity < 0.8.0, ensure SafeMath is used for all arithmetic. "
            "Prefer upgrading to 0.8+ which has built-in overflow/underflow protection.",
            "arithmetic")

    if "initialization" in categories:
        add_rec("HIGH",
            "Protect initializer functions",
            "Ensure initializer is called atomically in the same transaction as proxy deployment. "
            "Use OpenZeppelin's `initializer` modifier (only runs once) and remove "
            "the initializer function after deployment. Consider using `reinitializer` "
            "with version numbers for upgradeable proxies.",
            "initialization")

    if "selfdestruct-call" in report["code_analysis"]["risk_sigs"]:
        add_rec("CRITICAL",
            "Audit selfdestruct usage",
            "selfdestruct permanently destroys a contract. Ensure it is only callable "
            "by authorized roles. In Solidity 0.8+, selfdestruct is deprecated and "
            "will be removed in future versions.",
            "selfdestruct")

    if "delegatecall-usage" in report["code_analysis"]["risk_sigs"]:
        add_rec("HIGH",
            "Validate library addresses",
            "delegatecall executes code in your contract's context. Ensure library addresses "
            "are immutable and the library code has been audited. Use EOAs or verified "
            "immutable contracts as libraries.",
            "delegatecall")

    if "randomness-source" in report["code_analysis"]["risk_sigs"]:
        add_rec("MEDIUM",
            "Use Commit-Reveal scheme for randomness",
            "Block-based randomness (blockhash, timestamp) is manipulable by validators. "
            "Consider Chainlink VRF for verifiable randomness, or a commit-reveal scheme.",
            "randomness")

    if "nft" in categories:
        add_rec("MEDIUM",
            "Validate NFT callbacks",
            "Ensure ERC721/ERC1155 receiver hooks validate the operator and token IDs. "
            "Don't assume that onERC721Received means the token was actually transferred.",
            "nft")

    if "encoding" in categories:
        add_rec("MEDIUM",
            "Avoid abi.encodePacked for multi-variable inputs",
            "Use abi.encode() instead of encodePacked() when encoding multiple variables "
            "that could lead to hash collisions. For signatures, use EIP-712 typed data hashing.",
            "encoding")

    if not recs:
        add_rec("LOW",
            "Continue secure development practices",
            "No specific vulnerabilities detected, but always follow secure coding best practices: "
            "use battle-tested libraries, minimize contract complexity, and have code audited.",
            "general")

    report["recommendations"] = recs
    return report


def _merge_duplicate_categories(results: list[dict]) -> list[dict]:
    """Collapse multiple records of the same vulnerability category into one."""
    by_cat: dict[str, dict] = {}
    for r in results:
        cats = _detect_record_categories(r)
        primary_cat = cats[0] if cats else "other"
        key = primary_cat
        if key in by_cat:
            # Keep the one with higher score
            if r["similarity_score"] > by_cat[key]["similarity_score"]:
                by_cat[key] = r
        else:
            by_cat[key] = r
    return list(by_cat.values())


def detect(source_code: str, top_k: int = 5, *, use_llm: bool = True) -> dict[str, Any]:
    """
    Main detection entry point.

    Parameters
    ----------
    source_code : Solidity contract source code (single file or multi-file string)
    top_k       : Maximum number of similar POCs to retrieve (default 5)
    use_llm     : If True (default), use LLM to understand code semantics first.
                  Falls back to rule-based code_parser if LLM is unavailable.

    Returns
    -------
    A report dict with keys:
        code_analysis               : dict from LLM preprocessor (or code_parser fallback)
        llm_analysis               : raw LLM output if use_llm=True
        detected_vulnerabilities    : list of dicts
        similar_cases               : list of similar POC records
        recommendations             : list of recommended fixes
        summary                     : executive summary (computed after)
    """
    # ── Step 1: Analyze code semantics (LLM primary, rules fallback) ─────────
    llm_analysis: dict[str, Any] = {}
    code_analysis: dict[str, Any]

    if use_llm:
        try:
            from rag.llm_preprocessor import analyze as llm_analyze
            llm_analysis = llm_analyze(source_code)
            code_analysis = llm_analysis
            if llm_analysis.get("fallback_used"):
                # LLM failed, also run code_parser as backup
                from rag.code_parser import extract_patterns
                rule_result = extract_patterns(source_code)
                # Merge: use rule-based sigs if LLM didn't provide them
                if not code_analysis.get("risk_sigs"):
                    code_analysis["risk_sigs"] = rule_result.get("risk_sigs", [])
                if not code_analysis.get("categories"):
                    code_analysis["categories"] = rule_result.get("categories", [])
        except Exception:
            from rag.code_parser import extract_patterns
            code_analysis = extract_patterns(source_code)
    else:
        from rag.code_parser import extract_patterns
        code_analysis = extract_patterns(source_code)
    # ── Step 2: Retrieve similar POCs ────────────────────────────────────
    raw_results = search(source_code, code_patterns=code_analysis, top_k=top_k)

    # ── Step 3: Merge duplicates by category ────────────────────────────
    merged = _merge_duplicate_categories(raw_results)

    # ── Step 4: Build vulnerability list ────────────────────────────────
    vulns: list[dict[str, Any]] = []
    protective = set(code_analysis.get("protective_sigs", []))
    risk_sigs = set(code_analysis.get("risk_sigs", []))

    # Signatures that indicate a genuinely unrecoverable state
    _UNRECOVERABLE = {
        "selfdestruct-call", "suicide-call",
        "unprotected-nft-callback",
    }
    # Signatures where the presence of a matching protective sig
    # should downgrade the severity (even if the record says reentrancy).
    _PROTECTIVE_MAP: dict[str, set[str]] = {
        "reentrancy": {"reentrancy-guard", "reentrancy-check",
                        "reentrancy-lock-flag"},
        "access_control": {"openzeppelin-ownable", "openzeppelin-accesscontrol",
                           "explicit-sender-check"},
        "arithmetic": {"safemath-used", "safe-cast"},
        "encoding": set(),
        "delegatecall": set(),
        "randomness": set(),
    }

    for r in merged:
        cats = _detect_record_categories(r)
        primary_cat = cats[0] if cats else "other"

        # Determine base severity from category
        base = VULN_SEVERITY_LABELS.get(primary_cat, "MEDIUM")
        severity = base

        # Downgrade when code has protective measures for this category
        relevant_protective = _PROTECTIVE_MAP.get(primary_cat, set())
        if relevant_protective and protective.intersection(relevant_protective):
            if severity == "HIGH":
                severity = "LOW"
            elif severity == "MEDIUM":
                severity = "LOW"

        # Elevate to CRITICAL only for truly unrecoverable states
        # (selfdestruct, unprotected NFT callbacks — not just high priority)
        critical_sigs_found = risk_sigs.intersection(_UNRECOVERABLE)
        if critical_sigs_found:
            severity = "CRITICAL"

        vulns.append({
            "vuln_type": r["vuln_type"],
            "primary_category": primary_cat,
            "severity": severity,
            "confidence": r["similarity_score"],
            "description": r["description"],
            "poc_template": r["poc_template"],
            "mitigation": r["mitigation"],
            "references": r.get("references", []),
            "matched_signatures": r["matched_signatures"],
            "source_protocol": r["source_protocol"],
            "code_pattern_match_score": r["code_match_score"],
            "dense_score": r["dense_score"],
        })

    # Sort by confidence descending
    vulns.sort(key=lambda v: v["confidence"], reverse=True)

    # ── Step 5: Build report ─────────────────────────────────────────────
    report: dict[str, Any] = {
        "code_analysis": code_analysis,
        "llm_analysis": llm_analysis if llm_analysis else {},
        "detected_vulnerabilities": vulns,
        "similar_cases": [
            {
                "vuln_type": r["vuln_type"],
                "source_protocol": r["source_protocol"],
                "description": r["description"],
                "poc_template": r["poc_template"],
                "similarity_score": r["similarity_score"],
                "matched_signatures": r["matched_signatures"],
            }
            for r in merged
        ],
        "raw_retrieval_results": raw_results,
    }

    # ── Step 6: Post-process ─────────────────────────────────────────────
    report = _build_summary(report)
    report = _build_recommendations(report)

    return report


def detect_quick(source_code: str) -> list[str]:
    """
    Convenience wrapper. Returns a flat list of string warnings.
    Use detect() for the full structured report.
    """
    report = detect(source_code, top_k=5)
    lines: list[str] = []

    summary = report["summary"]
    lines.append(f"[{summary['risk_level']}] {summary['verdict']}")
    lines.append("")

    for v in report["detected_vulnerabilities"]:
        badge = f"[{v['severity']}]"
        lines.append(
            f"{badge} {v['vuln_type']} "
            f"(confidence={v['confidence']:.2f}, protocol={v['source_protocol']})"
        )
        if v.get("description"):
            # Truncate long descriptions
            desc = v["description"]
            if len(desc) > 200:
                desc = desc[:200] + "..."
            lines.append(f"  → {desc}")
        if v.get("mitigation"):
            mit = v["mitigation"]
            if len(mit) > 200:
                mit = mit[:200] + "..."
            lines.append(f"  → Mitigation: {mit}")

    if not report["detected_vulnerabilities"]:
        lines.append("No significant vulnerabilities detected.")

    return lines


# ---------------------------------------------------------------------------
# Formatting utilities
# ---------------------------------------------------------------------------

def _severity_color(severity: str) -> str:
    colors = {
        "CRITICAL": "\033[91m",   # red
        "HIGH":     "\033[93m",   # yellow
        "MEDIUM":   "\033[94m",   # blue
        "LOW":      "\033[92m",   # green
    }
    return colors.get(severity, "\033[0m")


def _color_reset() -> str:
    return "\033[0m"


def format_report(report: dict, use_color: bool = True) -> str:
    """
    Pretty-print a detection report to a human-readable string.
    """
    lines: list[str] = []
    sep = "=" * 72
    sub = "-" * 72

    lines.append(sep)
    lines.append("  AutoAudit RAG Vulnerability Detection Report")
    lines.append(sep)

    # ── Summary ──────────────────────────────────────────────────────────
    summary = report.get("summary", {})
    risk = summary.get("risk_level", "UNKNOWN")
    color = _severity_color(risk) if use_color else ""
    reset = _color_reset() if use_color else ""

    lines.append(f"\n  Verdict     : {color}{risk}{reset} — {summary.get('verdict', '')}")
    lines.append(f"  Total issues: {summary.get('total_vulnerabilities', 0)}")
    lines.append(
        f"  Breakdown   : "
        f"{_severity_color('CRITICAL') if use_color else ''}CRITICAL={summary.get('critical_count', 0)}{_color_reset() if use_color else ''} | "
        f"{_severity_color('HIGH') if use_color else ''}HIGH={summary.get('high_count', 0)}{_color_reset() if use_color else ''} | "
        f"{_severity_color('MEDIUM') if use_color else ''}MEDIUM={summary.get('medium_count', 0)}{_color_reset() if use_color else ''} | "
        f"{_severity_color('LOW') if use_color else ''}LOW={summary.get('low_count', 0)}{_color_reset() if use_color else ''}"
    )

    # ── Code Analysis ────────────────────────────────────────────────────
    code_analysis = report.get("code_analysis", {})
    lines.append(f"\n{sub}")
    lines.append("  Code Analysis")
    lines.append(sub)
    lines.append(f"  Risk score  : {code_analysis.get('risk_score', 0):.3f}")
    lines.append(f"  Categories  : {', '.join(code_analysis.get('categories', [])) or 'None'}")
    lines.append(f"  Patterns    : {len(code_analysis.get('patterns', []))} detected")

    issues = code_analysis.get("detected_issues", [])
    if issues:
        lines.append("  Flags:")
        for issue in issues:
            if "[RISK]" in issue and use_color:
                lines.append(f"    \033[91m{issue}\033[0m")
            elif "[SAFE]" in issue and use_color:
                lines.append(f"    \033[92m{issue}\033[0m")
            else:
                lines.append(f"    {issue}")

    # ── Vulnerabilities ─────────────────────────────────────────────────
    lines.append(f"\n{sub}")
    lines.append("  Detected Vulnerabilities")
    lines.append(sub)
    vulns = report.get("detected_vulnerabilities", [])
    if not vulns:
        lines.append("  (none)")
    for i, v in enumerate(vulns, 1):
        sev_color = _severity_color(v["severity"]) if use_color else ""
        sev_reset = _color_reset() if use_color else ""
        lines.append(
            f"\n  [{i}] {sev_color}{v['severity']}{sev_reset} | {v['vuln_type']} "
            f"(confidence={v['confidence']:.2f})"
        )
        lines.append(f"      Category : {v['primary_category']}")
        lines.append(f"      Protocol : {v.get('source_protocol', 'N/A')}")
        if v.get("description"):
            lines.append(f"      Desc     : {v['description'][:300]}")
        if v.get("mitigation"):
            lines.append(f"      Mitigation: {v['mitigation'][:200]}")
        if v.get("matched_signatures"):
            lines.append(f"      Patterns  : {', '.join(v['matched_signatures'][:5])}")
        if v.get("references"):
            refs = v["references"]
            if isinstance(refs, list):
                for ref in refs[:2]:
                    lines.append(f"      Ref      : {ref}")

    # ── Recommendations ──────────────────────────────────────────────────
    lines.append(f"\n{sub}")
    lines.append("  Recommendations")
    lines.append(sub)
    recs = report.get("recommendations", [])
    if not recs:
        lines.append("  (none)")
    for i, r in enumerate(recs, 1):
        sev_color = _severity_color(r["severity"]) if use_color else ""
        sev_reset = _color_reset() if use_color else ""
        lines.append(f"\n  {i}. {sev_color}[{r['severity']}]{sev_reset} {r['title']}")
        lines.append(f"     {r['body']}")

    lines.append(f"\n{sep}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Self-test (run with: python rag/vuln_detector.py)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # -------------------------------------------------------------------------
    # Self-test: User-written (victim) contracts, NOT attack POC code.
    #
    # The RAG knowledge base stores vulnerability descriptions and POC
    # patterns.  The code parser detects vulnerable patterns IN THE USER'S
    # OWN contract, then retrieves similar historical cases from the DB.
    # -------------------------------------------------------------------------

    # ── Test 1: Realistic vulnerable vault (user-written) ──────────────────
    DEMO_CODE_1 = r"""
pragma solidity ^0.8.0;

/// @title SimpleBank — a user's first DeFi contract
/// This is what a developer would write and deploy.
contract SimpleBank {
    mapping(address => uint) private balances;
    uint256 public totalDeposits;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    /// @notice Withdraw deposited funds
    /// @param amount How much to withdraw in wei
    function withdraw(uint amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");

        // BUG: external call BEFORE state update — classic reentrancy
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "transfer failed");

        balances[msg.sender] -= amount;  // state updated AFTER external call
        totalDeposits -= amount;
    }

    function getBalance(address account) external view returns (uint) {
        return balances[account];
    }

    receive() external payable {}
}
"""
    print("=" * 72)
    print("SELF-TEST 1 — User-written vulnerable vault")
    print("=" * 72)
    report = detect(DEMO_CODE_1, top_k=3)
    print(format_report(report))

    print()

    # ── Test 2: Oracle consumer (user-written) ─────────────────────────────
    DEMO_CODE_2 = r"""
pragma solidity ^0.8.0;

// User's own lending protocol
interface AggregatorV3Interface {
    function latestRoundData()
        external view returns (uint80 roundId, int256 answer,
                               uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

contract MyLending {
    AggregatorV3Interface public priceFeed;

    constructor(address _feed) {
        priceFeed = AggregatorV3Interface(_feed);
    }

    /// @notice Get current ETH/USD price
    /// @return price scaled to 8 decimals
    function getPrice() external view returns (int) {
        // BUG: No staleness check on Chainlink — can return stale price
        (uint80 roundId, int256 price, , uint256 updatedAt, uint80 answeredInRound) =
            priceFeed.latestRoundData();
        return price;
    }

    /// @notice Liquidate undercollateralized positions
    /// @param borrower Address to liquidate
    function liquidate(address borrower) external {
        int price = getPrice();
        // Uses stale price — attacker can manipulate before liquidation
        // ...
    }
}
"""
    print("=" * 72)
    print("SELF-TEST 2 — User-written oracle consumer (no staleness check)")
    print("=" * 72)
    report2 = detect(DEMO_CODE_2, top_k=3)
    print(format_report(report2))

    print()

    # ── Test 3: Safe contract (user-written with protections) ───────────────
    DEMO_CODE_3 = r"""
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

/// @title SafeVault — a user's improved version with protections
contract SafeVault is ReentrancyGuard, Ownable {
    mapping(address => uint) private balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    /// @notice Withdraw with reentrancy protection
    function withdraw(uint amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "insufficient balance");

        // CEI pattern: state update BEFORE external call
        balances[msg.sender] -= amount;

        // Safe transfer (reverts on failure, 2300 gas stipend)
        payable(msg.sender).transfer(amount);
    }

    function getBalance(address a) external view returns (uint) {
        return balances[a];
    }

    receive() external payable {}
}
"""
    print("=" * 72)
    print("SELF-TEST 3 — Safe contract (with ReentrancyGuard + CEI)")
    print("=" * 72)
    report3 = detect(DEMO_CODE_3, top_k=3)
    print(format_report(report3))
