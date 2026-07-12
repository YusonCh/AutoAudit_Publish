"""Finding normalization and verification status helpers.

Reference: the parts of this file that use differential_evidence to classify
execution-confirmed, unverified, or refuted findings are inspired by the
differential verification design in the paper "SmartPoC: Generating Executable
and Validated PoCs for Smart Contract Bug Reports" (arXiv 2511.12993v3).
"""

from __future__ import annotations

import re
from typing import Any


RISK_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
    "unknown": 0,
}

SANDBOX_FRIENDLY_TYPES = (
    "reentrancy",
    "donation",
    "share",
    "accounting",
    "oracle",
    "reward",
    "access",
    "authorization",
    "liquidation",
    "price",
    "signature",
    "replay",
)

POC_OPTIONAL_TYPES = (
    "random",
    "randomness",
    "timestamp",
    "time",
    "unchecked",
    "low-level",
    "low level",
    "short address",
    "front-running",
    "front running",
    "transaction order",
    "denial",
    "dos",
    "arithmetic",
    "overflow",
    "underflow",
)


def normalize_candidate_findings(raw: Any) -> list[dict[str, Any]]:
    """Normalize upstream RAG/LLM findings into AutoAudit's verification schema."""
    findings = _coerce_findings(raw)
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()

    for index, item in enumerate(findings, start=1):
        if not isinstance(item, dict):
            continue
        finding_id = str(item.get("finding_id") or item.get("id") or f"candidate-{index:03d}").strip()
        title = str(item.get("title") or item.get("vuln_type") or "Unclassified candidate").strip()
        vuln_type = _normalize_vuln_type(str(item.get("vuln_type") or title))
        key = _dedup_key(title, vuln_type, item)
        if key in seen:
            continue
        seen.add(key)

        severity = str(item.get("severity_hint") or item.get("severity") or item.get("risk") or "medium").lower()
        if severity not in RISK_ORDER:
            severity = "medium"

        normalized.append(
            {
                "finding_id": finding_id,
                "title": title,
                "vuln_type": vuln_type,
                "severity_hint": severity,
                "confidence": _coerce_confidence(item.get("confidence")),
                "summary": str(item.get("summary") or item.get("description") or item.get("rationale") or "").strip(),
                "code_locations": _coerce_list(item.get("code_locations") or item.get("locations")),
                "root_cause": str(item.get("root_cause") or item.get("cause") or "").strip(),
                "attack_path": _coerce_list(item.get("attack_path") or item.get("exploit_path")),
                "preconditions": _coerce_list(item.get("preconditions")),
                "expected_impact": str(item.get("expected_impact") or item.get("impact") or "").strip(),
                "suggested_state_queries": _coerce_list(item.get("suggested_state_queries") or item.get("state_queries")),
                "kg_references": _coerce_list(item.get("kg_references")),
                "rag_sources": _coerce_list(item.get("rag_sources") or item.get("sources")),
                "verification_strategy": _verification_strategy(vuln_type, title, item),
            }
        )

    normalized.sort(key=_priority_key, reverse=True)
    return normalized


def select_active_finding(findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    for finding in findings:
        if finding.get("verification_strategy") == "sandbox_poc":
            return finding
    return findings[0] if findings else None


def finding_to_hypothesis(finding: dict[str, Any] | None) -> str:
    if not finding:
        return "No candidate finding available."
    parts = [
        str(finding.get("title") or ""),
        str(finding.get("summary") or ""),
        str(finding.get("root_cause") or ""),
        " -> ".join(str(step) for step in finding.get("attack_path") or []),
    ]
    return " ".join(part for part in parts if part).strip()


def build_code_review_result(
    finding: dict[str, Any],
    *,
    kg_evidence: dict[str, Any] | None = None,
    rag_context: list | None = None,
    focused_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    static_evidence = assess_static_evidence(
        finding,
        kg_evidence=kg_evidence,
        rag_context=rag_context,
        focused_context=focused_context,
    )
    return {
        "finding_id": finding.get("finding_id"),
        "title": finding.get("title"),
        "vuln_type": finding.get("vuln_type"),
        "final_status": "statically_supported",
        "verification_status": "statically_supported",
        "severity": finding.get("severity_hint") or "medium",
        "execution_confirmed": False,
        "poc_required": False,
        "poc_status": "not_applicable",
        "static_evidence": static_evidence,
        "reason": "Finding is better handled as static/code-review evidence than executable sandbox PoC.",
        "candidate": finding,
    }


def assess_static_evidence(
    finding: dict[str, Any] | None,
    *,
    kg_evidence: dict[str, Any] | None = None,
    rag_context: list | None = None,
    focused_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score whether a finding has enough non-PoC evidence to be preserved."""
    finding = finding or {}
    kg_evidence = kg_evidence or {}
    focused_context = focused_context or {}
    reasons: list[str] = []
    score = 0

    confidence = float(finding.get("confidence") or 0.0)
    if confidence >= 0.7:
        score += 2
        reasons.append(f"candidate confidence {confidence:.2f}")
    elif confidence >= 0.5:
        score += 1
        reasons.append(f"candidate confidence {confidence:.2f}")

    if finding.get("code_locations"):
        score += 2
        reasons.append("code locations provided")
    if finding.get("summary") or finding.get("root_cause") or finding.get("attack_path"):
        score += 1
        reasons.append("candidate explanation provided")
    if finding.get("kg_references"):
        score += 1
        reasons.append("finding contains KG references")
    if kg_evidence.get("semantics"):
        score += 1
        reasons.append("KG semantic evidence retrieved")
    if rag_context:
        score += 1
        reasons.append("RAG context retrieved")
    if focused_context.get("selected_functions") or focused_context.get("focused_source"):
        score += 1
        reasons.append("focused source context extracted")
    if finding.get("verification_strategy") == "code_review_only":
        score += 2
        reasons.append("category marked for code review evidence")

    severity = str(finding.get("severity_hint") or "").lower()
    if severity in ("high", "critical") and score >= 1:
        score += 1
        reasons.append(f"{severity} severity candidate")

    strength = "strong" if score >= 3 else "weak"
    return {"strength": strength, "score": score, "reasons": reasons}


def poc_required_for_finding(finding: dict[str, Any] | None) -> bool:
    finding = finding or {}
    strategy = str(finding.get("verification_strategy") or "").lower()
    if strategy == "code_review_only":
        return False
    text = " ".join(
        str(finding.get(key) or "")
        for key in ("vuln_type", "title", "summary", "root_cause", "expected_impact")
    ).lower()
    if any(token in text for token in POC_OPTIONAL_TYPES):
        return False
    return strategy == "sandbox_poc" or any(token in text for token in SANDBOX_FRIENDLY_TYPES)


def classify_verification_status(
    *,
    static_evidence: dict[str, Any],
    poc_required: bool,
    poc_status: str,
    sandbox_success: bool = False,
    differential_confirmed: bool = False,
    exploit_refuted: bool = False,
    has_evidence: bool = True,
) -> str:
    strength = str((static_evidence or {}).get("strength") or "weak")
    static_strong = strength == "strong"

    if sandbox_success and differential_confirmed:
        return "verified"
    if exploit_refuted:
        return "rejected_or_low_confidence"
    if not poc_required and static_strong and poc_status in ("not_applicable", "skipped"):
        return "statically_supported"
    if poc_status in ("failed_generation", "failed_validation", "failed_sanitizer"):
        return "needs_review" if has_evidence else "low_confidence"
    if poc_status in ("failed_sandbox", "failed_compile", "failed_runtime"):
        return "unverified_but_supported" if static_strong else "needs_review"
    if not has_evidence and poc_status in ("missing", "skipped", "not_applicable"):
        return "low_confidence"
    if static_strong and poc_status in ("missing", "skipped"):
        return "unverified_but_supported"
    return "needs_review"


def build_verification_finding_result(
    *,
    active_finding: dict[str, Any],
    kg_evidence: dict[str, Any] | None = None,
    rag_context: list | None = None,
    focused_context: dict[str, Any] | None = None,
    poc_status: str,
    poc_error: str = "",
    sandbox_result: dict[str, Any] | None = None,
    differential_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sandbox_result = sandbox_result or {}
    differential_evidence = differential_evidence or {}
    static_evidence = assess_static_evidence(
        active_finding,
        kg_evidence=kg_evidence,
        rag_context=rag_context,
        focused_context=focused_context,
    )
    poc_required = poc_required_for_finding(active_finding)
    sandbox_success = sandbox_result.get("success") is True
    differential_confirmed = differential_evidence.get("confirmed") is True
    exploit_refuted = _is_exploit_refuted(sandbox_result, differential_evidence)
    has_evidence = bool(static_evidence.get("score", 0) > 0)
    status = classify_verification_status(
        static_evidence=static_evidence,
        poc_required=poc_required,
        poc_status=poc_status,
        sandbox_success=sandbox_success,
        differential_confirmed=differential_confirmed,
        exploit_refuted=exploit_refuted,
        has_evidence=has_evidence,
    )
    return {
        "finding_id": active_finding.get("finding_id") or "active-finding",
        "title": active_finding.get("title"),
        "vuln_type": active_finding.get("vuln_type"),
        "final_status": status,
        "verification_status": status,
        "severity": active_finding.get("severity_hint") or "medium",
        "execution_confirmed": sandbox_success and differential_confirmed,
        "sandbox_success": sandbox_success,
        "sandbox_error_type": sandbox_result.get("error_type"),
        "poc_required": poc_required,
        "poc_status": poc_status,
        "poc_error": poc_error,
        "static_evidence": static_evidence,
        "differential_evidence": differential_evidence,
        "candidate": active_finding,
    }


def _coerce_findings(raw: Any) -> list[Any]:
    if isinstance(raw, dict):
        value = raw.get("findings")
        if isinstance(value, list):
            return value
        return [raw]
    if isinstance(raw, list):
        return raw
    return []


def _coerce_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, str):
        parts = [p.strip(" -\t") for p in re.split(r"\n+|;\s*", value) if p.strip()]
        return parts or [value]
    return [value]


def _coerce_confidence(value: Any) -> float:
    try:
        parsed = float(value)
    except Exception:
        return 0.5
    if parsed > 1:
        parsed = parsed / 100
    return max(0.0, min(parsed, 1.0))


def _normalize_vuln_type(value: str) -> str:
    lower = (value or "").lower()
    if any(token in lower for token in ("donation", "inflation", "share")):
        return "share-accounting/donation-attack"
    if "reentr" in lower:
        return "reentrancy"
    if any(token in lower for token in ("access", "owner", "admin", "authorization")):
        return "access-control/admin-risk"
    if any(token in lower for token in ("oracle", "price")):
        return "oracle/price-manipulation"
    if "reward" in lower:
        return "reward-accounting"
    return value.strip() or "unknown"


def _verification_strategy(vuln_type: str, title: str, item: dict[str, Any]) -> str:
    text = " ".join(
        [
            vuln_type,
            title,
            str(item.get("summary") or ""),
            str(item.get("root_cause") or ""),
            " ".join(str(step) for step in _coerce_list(item.get("attack_path"))),
        ]
    ).lower()
    if any(token in text for token in ("owner can", "admin can", "centralization", "timelock", "emergencysweep")):
        return "code_review_only"
    if any(token in text for token in POC_OPTIONAL_TYPES):
        return "code_review_only"
    if any(token in text for token in SANDBOX_FRIENDLY_TYPES):
        return "sandbox_poc"
    return "needs_review"


def _priority_key(item: dict[str, Any]) -> tuple[int, float, int]:
    strategy_bonus = 2 if item.get("verification_strategy") == "sandbox_poc" else 1
    return (
        RISK_ORDER.get(str(item.get("severity_hint") or "unknown").lower(), 0),
        float(item.get("confidence") or 0.0),
        strategy_bonus,
    )


def _dedup_key(title: str, vuln_type: str, item: dict[str, Any]) -> str:
    functions = []
    for loc in _coerce_list(item.get("code_locations")):
        if isinstance(loc, dict):
            functions.append(str(loc.get("function") or ""))
    clean_title = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return f"{vuln_type}:{clean_title}:{','.join(functions)}"


def _is_exploit_refuted(sandbox_result: dict[str, Any], differential_evidence: dict[str, Any]) -> bool:
    reason = " ".join(
        str(value or "")
        for value in (
            sandbox_result.get("stderr"),
            sandbox_result.get("stdout"),
            sandbox_result.get("test_summary"),
            differential_evidence.get("reason"),
        )
    ).lower()
    return any(
        token in reason
        for token in (
            "not exploitable",
            "attack is not feasible",
            "exploit not feasible",
            "cannot cause any observable state change",
            "no impact",
            "refute",
            "refuted",
        )
    )
