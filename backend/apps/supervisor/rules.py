"""
Layer 1: Fast Rule Checks (zero LLM cost)

Pure string, regex, and structure checks that finish in milliseconds.
Each rule returns (rule_name, passed: bool, detail: str).
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Rule definitions: (name, description, check_fn, severity_on_violation)
# check_fn(state_snapshot, phase, status) -> (passed: bool, detail: str)
# ---------------------------------------------------------------------------

# --- Engineering heuristics ---

def _check_contract_keyword(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Generated contract must contain the contract keyword"""
    code = (state or {}).get("contract_code", "") or (state or {}).get("contract_source", "")
    if not code:
        return True, "no contract code to check"
    if "contract " in code:
        return True, "contract keyword found"
    return False, "source does not contain 'contract' declaration"


def _check_min_code_length(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Contract code is too short"""
    code = (state or {}).get("contract_code", "") or (state or {}).get("contract_source", "")
    if not code:
        return True, "no code to measure"
    length = len(code)
    if length > 100:
        return True, f"code length {length} chars, ok"
    return False, f"code too short ({length} chars), likely incomplete generation"


def _check_analysis_length(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Analysis result is too short; the LLM may not have analyzed carefully"""
    analysis = (state or {}).get("analysis_result", "")
    if not analysis:
        return True, "no analysis result to check"
    if len(analysis) >= 50:
        return True, f"analysis {len(analysis)} chars, ok"
    return False, f"analysis too short ({len(analysis)} chars), LLM may have shortcut"


def _check_test_code_presence(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Check whether test code was generated"""
    test = (state or {}).get("test_code", "") or (state or {}).get("generated_test", "")
    if test:
        return True, f"test code present ({len(test)} chars)"
    return False, "no test code generated; sandbox verification will be skipped"


def _check_audit_report_valid(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Check whether audit report has a valid structure"""
    report = (state or {}).get("final_report", {}) or (state or {}).get("audit_gate_summary", {})
    if not report:
        report = (state or {}).get("audit_result", {})
    if not report or report == {}:
        return True, "no audit report to validate"
    if isinstance(report, dict):
        return True, "audit report is a valid dict"
    return False, f"audit report is not a dict: {type(report).__name__}"


def _check_sandbox_compile(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Check whether sandbox has compile errors"""
    sb = (state or {}).get("sandbox_result", {})
    if not sb or not isinstance(sb, dict):
        return True, "no sandbox result to check"
    success = sb.get("success")
    error_type = sb.get("error_type", "")
    if success is False and error_type == "compile_error":
        return False, f"compile failed: {sb.get('error','')[:120]}"
    return True, "no compile errors"


def _check_fix_patch_size(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Check whether fix patch is valid and not identical to the original contract"""
    original = (state or {}).get("original_contract", "")
    fixed = (state or {}).get("fixed_contract", "")
    if not original or not fixed:
        return True, "no comparison available"
    if original.strip() == fixed.strip():
        return False, "fixed contract is identical to original; no fix applied"
    return True, "contract changed by fix"


def _check_retry_loop(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Check whether fix retry entered a loop"""
    retries = (state or {}).get("retry_count", 0)
    if retries >= 3:
        return False, f"sandbox retried {retries} times, may be stuck in self-heal loop"
    return True, f"retry count {retries}, ok"


# --- Solidity security keyword scans ---
# High-severity patterns that warrant immediate attention

DANGEROUS_PATTERNS = [
    (r"\.delegatecall\s*\(", "delegatecall used", "high"),
    (r"tx\.origin", "tx.origin used (phishing risk)", "critical"),
    (r"selfdestruct\s*\(", "selfdestruct used", "high"),
    (r"block\.timestamp", "block.timestamp in logic (manipulation risk)", "medium"),
    (r"\.transfer\s*\(", "unstoppable .transfer may break with gas changes", "low"),
]


def _check_dangerous_patterns(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Scan dangerous patterns in contract code"""
    code = (state or {}).get("contract_code", "") or (state or {}).get("contract_source", "")
    if not code:
        return True, "no code to scan"
    hits = []
    for pattern, desc, severity in DANGEROUS_PATTERNS:
        matches = re.findall(pattern, code, re.IGNORECASE)
        if matches:
            hits.append(f"[{severity}] {desc} ({len(matches)} occurrences)")
    if hits:
        return False, "dangerous patterns found: " + "; ".join(hits)
    return True, "no dangerous patterns detected"


def _check_routing_confidence(state: dict[str, Any], phase: str, status: str) -> tuple[bool, str]:
    """Routing confidence is too low"""
    confidence = (state or {}).get("llm_confidence", 1.0)
    if confidence is None:
        return True, "no confidence to check"
    if confidence >= 0.45:
        return True, f"confidence {confidence}, ok"
    return False, f"low routing confidence: {confidence}"


# ---------------------------------------------------------------------------
# Phase → rule mapping
# ---------------------------------------------------------------------------

PHASE_RULES: dict[str, list[callable]] = {
    # Intake / Routing phases
    "routing": [
        _check_routing_confidence,
    ],
    "generation": [
        _check_analysis_length,
        _check_contract_keyword,
        _check_min_code_length,
        _check_test_code_presence,
        _check_dangerous_patterns,
    ],
    "audit": [
        _check_min_code_length,
        _check_dangerous_patterns,
    ],
    "fix": [
        _check_fix_patch_size,
        _check_dangerous_patterns,
    ],
    "sandbox": [
        _check_sandbox_compile,
        _check_retry_loop,
    ],
    "reporting": [
        _check_audit_report_valid,
    ],
}


def run_phase_rules(
    state_snapshot: dict[str, Any] | None,
    phase: str,
    status: str,
) -> dict[str, Any]:
    """
    Run all rule checks for the current phase.

    Returns:
        {
            "matched_rules": [rule_name, ...],
            "violations": [
                {"rule": rule_name, "severity": "low"|"medium"|"high"|"critical", "detail": str},
                ...
            ],
            "all_passed": bool,
        }
    """
    rules = PHASE_RULES.get(phase, [])
    state = state_snapshot or {}
    matched = []
    violations = []

    for rule_fn in rules:
        rule_name = rule_fn.__name__
        passed, detail = rule_fn(state, phase, status)
        matched.append(rule_name)
        if not passed:
            violation = {
                "rule": rule_name,
                "detail": detail,
                "severity": _rule_severity(rule_name),
            }
            violations.append(violation)

    return {
        "matched_rules": matched,
        "violations": violations,
        "all_passed": len(violations) == 0,
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_RULE_SEVERITY_MAP: dict[str, str] = {
    "_check_dangerous_patterns": "high",
    "_check_routing_confidence": "medium",
    "_check_min_code_length": "medium",
    "_check_test_code_presence": "low",
    "_check_contract_keyword": "high",
    "_check_analysis_length": "low",
    "_check_audit_report_valid": "low",
    "_check_sandbox_compile": "high",
    "_check_fix_patch_size": "high",
    "_check_retry_loop": "medium",
}


def _rule_severity(rule_name: str) -> str:
    for key, sev in _RULE_SEVERITY_MAP.items():
        if key in rule_name or rule_name in key:
            return sev
    return "low"
