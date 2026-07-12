"""
LangGraph vulnerability fix nodes: vulnerability analysis -> fix generation -> re-audit -> closed-loop report.
"""

from __future__ import annotations

import json
from langchain_core.messages import HumanMessage, SystemMessage
from apps.iam.llm_service import invoke_llm

from .graph_prompts import (
    FIX_ANALYZE_SYSTEM,
    FIX_GENERATE_SYSTEM,
    FIX_REPORT_SYSTEM,
    FIX_ADVICE_SYSTEM,
    fix_analyze_user_prompt,
    fix_generate_user_prompt,
    fix_report_user_prompt,
    fix_advice_user_prompt,
)
import re as _re

from apps.workflows.patterns import (
    PatternMatcher, PatternMatchResult, RepairabilityPolicy,
    SUPPORTED_VULN_CLASSES,
)

from .state import FixState

MAX_FIX_AUDIT_REPAIR_ROUNDS = 3


def _is_cn(text: str) -> bool:
    return bool(_re.search(r'[\u4e00-\u9fff]', text))


def _pick_prompt(base_text: str, cn: str, en: str) -> str:
    return en


def _extract_json_object(text: str) -> dict:
    value = (text or "").strip()
    fenced = _re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", value)
    if fenced:
        value = fenced.group(1).strip()
    else:
        obj = _re.search(r"\{[\s\S]*\}", value)
        if obj:
            value = obj.group(0)
    try:
        parsed = json.loads(value)
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _extract_solidity(text: str) -> str:
    value = (text or "").strip()
    fenced = _re.search(r"```(?:solidity|sol)?\s*([\s\S]*?)\s*```", value, _re.IGNORECASE)
    if fenced:
        return fenced.group(1).strip()
    marker = value.find("// SPDX-License-Identifier:")
    if marker >= 0:
        return value[marker:].strip()
    pragma = value.find("pragma solidity")
    if pragma >= 0:
        return value[pragma:].strip()
    return value if "contract " in value else ""


def pattern_match_node(state: FixState) -> dict:
    """Node 0: pattern recognition."""
    original_contract = state.get("original_contract", "")
    status_log = state.get("status_log", [])

    status_log.append({"node": "pattern_match", "message": "Starting contract pattern recognition..."})

    result = PatternMatcher.from_contract_source(original_contract)

    if result.matched:
        status_log.append({
            "node": "pattern_match",
            "message": f"Detected contract pattern: {result.pattern_label} (confidence={result.confidence:.2f})",
        })
        return {
            "pattern_id": result.pattern_id,
            "status_log": status_log,
        }

    status_log.append({"node": "pattern_match", "message": f"Contract pattern did not match the allowlist: {result.reason}"})
    return {
        "pattern_id": "",
        "status_log": status_log,
    }


def classify_and_check_node(state: FixState) -> dict:
    """Node 1: vulnerability classification and repairability check."""
    vuln_report = state.get("vuln_report", {})
    original_contract = state.get("original_contract", "")
    status_log = state.get("status_log", [])
    output_mode = state.get("output_mode", "advice")

    status_log.append({"node": "classify_check", "message": "Analyzing vulnerability type and repairability..."})

    policy_result = RepairabilityPolicy.check(vuln_report, original_contract)

    status_log.append({
        "node": "classify_check",
        "message": f"Repairability: {'repairable' if policy_result.repairable else 'not repairable'} - {policy_result.reason[:120]}",
    })

    return {
        "issue_class": policy_result.issue_class,
        "repairable": policy_result.repairable,
        "refusal_reason": policy_result.reason if not policy_result.repairable else "",
        "suggestions_json": policy_result.suggestions,
        "status_log": status_log,
    }


def analyze_vuln_node(state: FixState) -> dict:
    """Node 2: analyze the vulnerability report and create a fix plan."""
    contract = state.get("original_contract", "")
    vuln_report = state.get("vuln_report", {})
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    status_log = state.get("status_log", [])

    status_log.append({"node": "analyze_vuln", "message": "Starting vulnerability analysis..."})

    base_text = contract[:500] + str(vuln_report)[:500]
    system_prompt = FIX_ANALYZE_SYSTEM
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=fix_analyze_user_prompt(contract, vuln_report)),
    ]
    response = invoke_llm(
        app="fix",
        workflow="fix_workflow",
        node="analyze_vuln",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.3,
        max_tokens=1200,
        expect_json=False,
    )
    analysis = _extract_json_object(response.content)

    fix_plan = analysis.get("fix_plan", analysis.get("fix_strategy", "")) or response.content

    status_log.append({
        "node": "analyze_vuln",
        "message": f"Vulnerability analysis complete: {analysis.get('vuln_root_cause', '')[:100]}",
    })

    return {
        "fix_plan": fix_plan,
        "status_log": status_log,
    }


def generate_fix_node(state: FixState) -> dict:
    """Node 3: generate repair advice in advice mode or a patch in patch mode."""
    original = state.get("original_contract", "")
    fix_plan = state.get("fix_plan", "")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    status_log = state.get("status_log", [])
    output_mode = state.get("output_mode", "advice")
    repairable = state.get("repairable", True)
    issue_class = state.get("issue_class", "")

    # In advice mode, generate repair advice instead of a patch.
    if output_mode == "advice":
        status_log.append({"node": "generate_fix", "message": "Generating repair advice in advice mode..."})

        suggestions = state.get("suggestions_json", [])
        vuln_report = state.get("vuln_report", {})

        base_text = original[:500] + fix_plan[:500]
        system_prompt = FIX_ADVICE_SYSTEM
        messages = [
            SystemMessage(content=system_prompt),
            HumanMessage(content=fix_advice_user_prompt(vuln_report, fix_plan, original[:3000])),
        ]
        response = invoke_llm(
            app="fix",
            workflow="fix_workflow",
            node="generate_fix",
            messages=messages,
            user=user,
            guest_id=guest_id,
            temperature=0.3,
            max_tokens=1500,
            expect_json=True,
        )
        advice_data = response.parsed_json or {}

        suggestions_json = [
            {
                "type": "advice",
                "vuln_class": issue_class,
                "advice_summary": advice_data.get("advice_summary", ""),
                "affected_lines": advice_data.get("affected_lines", ""),
                "suggested_changes": advice_data.get("suggested_changes", ""),
                "risk_notes": advice_data.get("risk_notes", ""),
            }
        ]

        status_log.append({
            "node": "generate_fix",
            "message": "Repair advice generated",
        })

        return {
            "fixed_contract": "",  # Advice mode does not return the complete contract.
            "fix_patch": advice_data.get("advice_summary", ""),
            "suggestions_json": suggestions_json,
            "status_log": status_log,
        }

    # --- Patch mode: generate a complete patch. ---
    status_log.append({"node": "generate_fix", "message": "Generating repair patch in patch mode..."})

    base_text = original[:500] + fix_plan[:500]
    system_prompt = FIX_GENERATE_SYSTEM
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=fix_generate_user_prompt(original, fix_plan)),
    ]
    response = invoke_llm(
        app="fix",
        workflow="fix_workflow",
        node="generate_fix",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.3,
        max_tokens=2200,
        expect_json=False,
    )
    data = _extract_json_object(response.content)

    fixed_contract = data.get("fixed_contract") or _extract_solidity(response.content)
    fix_patch = data.get("fix_patch", "")

    if not fixed_contract.strip():
        raise RuntimeError("LLM did not generate valid fixed code")

    status_log.append({
        "node": "generate_fix",
        "message": f"Fixed code generated ({len(fixed_contract)} characters)",
    })

    return {
        "fixed_contract": fixed_contract,
        "fix_patch": fix_patch,
        "status_log": status_log,
    }


def re_audit_node(state: FixState) -> dict:
    """Node 3: run the deep audit gate on the fixed contract."""
    fixed_contract = state.get("fixed_contract", "")
    status_log = state.get("status_log", [])

    status_log.append({"node": "re_audit", "message": "Running re-audit on the fixed contract..."})

    try:
        from apps.audits.services import run_embedded_audit

        gate = run_embedded_audit(
            contract=fixed_contract,
            mode="deep",
            user=state.get("user"),
            guest_id=state.get("guest_id") or "",
            source_type="fix",
            source_id=int(state.get("fix_job_id") or 0),
            gate_context="fixed_contract",
            title="Fixed contract deep audit",
        )
        final_report = gate.final_report
        re_audit = {
            "passed": gate.status == "passed",
            "gate_status": gate.status,
            "risk_level": gate.risk_level,
            "summary": gate.summary,
            "audit_job_id": gate.audit_job_id,
            "blocking_findings": gate.blocking_findings,
            "original_vuln_hypothesis": final_report.get("vuln_hypothesis", ""),
            "rag_context_count": final_report.get("rag_context_count", 0),
        }

        status_log.append({
            "node": "re_audit",
            "message": f"Re-audit gate result: {gate.status}",
        })

        return {
            "re_audit_result": re_audit,
            "post_audit_job_id": gate.audit_job_id,
            "audit_gate_status": gate.status,
            "audit_gate_summary": gate.to_dict(),
            "status_log": status_log,
        }
    except Exception as e:
        status_log.append({"node": "re_audit", "message": f"Re-audit error: {str(e)}"})
        return {
            "re_audit_result": {"passed": False, "error": str(e), "gate_status": "needs_review"},
            "audit_gate_status": "needs_review",
            "audit_gate_summary": {"status": "needs_review", "summary": str(e)},
            "status_log": status_log,
        }


def _repair_from_audit_user_prompt(state: FixState) -> str:
    original = state.get("original_contract", "")
    vuln_report = state.get("vuln_report", {})
    fixed_contract = state.get("fixed_contract", "")
    fix_patch = state.get("fix_patch", "")
    gate_summary = state.get("audit_gate_summary") or {}
    history = state.get("audit_repair_history") or []
    return f"""Application task:
The fixed contract did not pass the re-audit gate. Continue fixing it based on the re-audit result until the gate can clearly pass.

Few-shot output shape:
{{
  "fixed_contract": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\ncontract FixedContract {{ ... }}",
  "fix_patch": "Addressed blocking_findings from re-audit and noted whether public interfaces remain compatible."
}}

Original vulnerability report:
{vuln_report}

Re-audit gate result:
{gate_summary}

Repair history:
{history[-3:]}

Previous patch notes:
{fix_patch}

Original contract:
```solidity
{original[:6000]}
```

Current fixed contract:
```solidity
{fixed_contract[:10000]}
```

Output strict JSON:
```json
{{
  "fixed_contract": "complete Solidity contract after this repair round",
  "fix_patch": "patch notes for this round, explaining how the re-audit findings were addressed"
}}
```

Requirements:
- Address failed / needs_review / blocking_findings from the re-audit gate
- Preserve core business logic and public interfaces unless a security fix requires changing them
- Do not only explain the issue; return the complete fixed contract
- Output JSON only, no markdown explanation."""


def repair_from_audit_node(state: FixState) -> dict:
    """Continue fixing the contract after a failed re-audit gate."""
    status_log = state.get("status_log", [])
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    round_no = int(state.get("audit_repair_round") or 0) + 1
    history = list(state.get("audit_repair_history") or [])
    gate_status = state.get("audit_gate_status", "")
    gate_summary = state.get("audit_gate_summary") or {}

    status_log.append({
        "node": "repair_from_audit",
        "message": f"Re-audit did not pass ({gate_status}); starting auto-repair round {round_no}...",
    })

    messages = [
        SystemMessage(
            content=(
                "You are AutoAudit's Solidity re-audit repair expert. "
                "System duty: continue repairing the contract based on the re-audit gate result, eliminating failed / needs_review / blocking_findings. "
                "System output contract: output strict JSON only with fields fixed_contract and fix_patch. "
                "Do not output markdown explanation and do not omit the complete contract code."
            )
        ),
        HumanMessage(content=_repair_from_audit_user_prompt(state)),
    ]
    response = invoke_llm(
        app="fix",
        workflow="fix_workflow",
        node="repair_from_audit",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.2,
        max_tokens=2600,
        expect_json=False,
    )
    data = _extract_json_object(response.content)
    fixed_contract = data.get("fixed_contract") or _extract_solidity(response.content) or state.get("fixed_contract", "")
    fix_patch = data.get("fix_patch") or state.get("fix_patch", "")

    if not fixed_contract.strip():
        raise RuntimeError("Auto-repair after re-audit did not return valid contract code")

    history.append({
        "round": round_no,
        "previous_gate_status": gate_status,
        "previous_gate_summary": gate_summary,
        "fix_patch": fix_patch,
    })
    status_log.append({
        "node": "repair_from_audit",
        "message": f"Auto-repair round {round_no} complete; preparing to re-audit",
    })

    return {
        "fixed_contract": fixed_contract,
        "fix_patch": fix_patch,
        "repair_notes": fix_patch,
        "audit_repair_round": round_no,
        "audit_repair_history": history,
        "status_log": status_log,
    }


def route_after_generate_fix_node(state: FixState) -> str:
    """Route after fix generation: advice mode goes to report, patch mode enters the audit loop."""
    output_mode = state.get("output_mode", "advice")
    if output_mode == "advice":
        return "report"
    return "re_audit"


def route_after_re_audit_node(state: FixState) -> str:
    """Conditional route after re-audit: report if passed, otherwise continue fixing within the round limit."""
    status = state.get("audit_gate_status", "")
    round_no = int(state.get("audit_repair_round") or 0)
    if status == "passed":
        return "report"
    if round_no < MAX_FIX_AUDIT_REPAIR_ROUNDS:
        return "repair_from_audit"
    return "report"


def summarize_fix_gate_outcome(state: FixState) -> dict:
    """Normalize the fixed-contract gate into UI-facing warning/risk buckets."""
    output_mode = state.get("output_mode", "advice")
    gate_status = str(state.get("audit_gate_status") or "")
    gate_summary = state.get("audit_gate_summary") or {}
    re_audit_result = state.get("re_audit_result") or {}
    risk_level = str(
        gate_summary.get("risk_level")
        or re_audit_result.get("risk_level")
        or ""
    ).lower()
    blocking = gate_summary.get("blocking_findings") or re_audit_result.get("blocking_findings") or []
    summary = str(gate_summary.get("summary") or re_audit_result.get("summary") or "")

    high_risk = gate_status in ("failed", "needs_review") or risk_level in ("high", "critical") or bool(blocking)
    has_warnings = (
        not high_risk
        and (
            gate_status == "passed"
            and (
                risk_level in ("medium", "unknown")
                or "warning" in summary.lower()
                or "warning" in summary.lower()
            )
        )
    )

    suggestions: list[dict] = []
    if isinstance(blocking, list) and blocking:
        for item in blocking[:5]:
            if not isinstance(item, dict):
                continue
            suggestions.append({
                "type": "high_risk",
                "severity": str(item.get("severity") or item.get("risk") or risk_level or "high"),
                "title": str(item.get("title") or item.get("finding_id") or "Blocking finding"),
                "detail": str(item.get("rationale") or item.get("reason") or "")[:600],
                "recommendation": "Continue manually fixing this blocking item, or adjust the requirement/architecture and submit the fix again.",
            })
    elif high_risk:
        suggestions.append({
            "type": "high_risk",
            "severity": risk_level or "high",
            "title": "Fix did not pass the re-audit gate",
            "detail": summary or f"Audit gate status is {gate_status or 'unknown'}.",
            "recommendation": "Do not ship the current fix; review the re-audit report, then continue fixing or request manual review.",
        })
    elif has_warnings:
        suggestions.append({
            "type": "warning",
            "severity": risk_level or "medium",
            "title": "Fix passed with warnings",
            "detail": summary,
            "recommendation": "This can be kept as a passing result, but review warnings and test coverage before delivery.",
        })

    if output_mode == "advice":
        verdict = "Advice generated; review manually before deciding whether to apply the fix"
        outcome_status = "advice"
    elif high_risk:
        verdict = "High risk: not passed"
        outcome_status = "needs_review"
    elif has_warnings:
        verdict = "Passed with warnings"
        outcome_status = "passed_with_warnings"
    else:
        verdict = "Security gate passed"
        outcome_status = "passed"

    return {
        "outcome_status": outcome_status,
        "verdict": verdict,
        "has_warnings": has_warnings,
        "has_high_risk": high_risk,
        "risk_level": risk_level or "unknown",
        "suggestions": suggestions,
    }


def fix_report_node(state: FixState) -> dict:
    """Report node: generate a closed-loop security report for advice or patch mode."""
    original_vuln = state.get("vuln_report", {})
    re_audit_result = state.get("re_audit_result", {})
    fix_patch = state.get("fix_patch", "")
    output_mode = state.get("output_mode", "advice")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    status_log = state.get("status_log", [])

    status_log.append({"node": "report", "message": "Generating closed-loop security report..."})

    # Advice mode has no re-audit data, so build the report directly from advice.
    if output_mode == "advice":
        suggestions = state.get("suggestions_json", [])
        outcome = summarize_fix_gate_outcome(state)
        advice_text = "\n".join(
            s.get("advice_summary", s.get("recommendation", ""))
            for s in suggestions
            if isinstance(s, dict)
        )
        report_summary = (
            f"Repair advice generated for vulnerability type: {state.get('issue_class', 'unknown')}.\n"
            f"Advice summary: {advice_text[:500]}"
        )
        final_report = {
            "vuln_original": original_vuln,
            "fix_patch": fix_patch,
            "re_audit_passed": None,  # Advice mode does not execute re-audit.
            "re_audit_detail": {},
            "audit_gate_status": "",
            "audit_gate_summary": None,
            "post_audit_job_id": None,
            "audit_repair_round": 0,
            "audit_repair_history": [],
            "summary": report_summary,
            "verdict": outcome["verdict"],
            "outcome_status": outcome["outcome_status"],
            "has_warnings": outcome["has_warnings"],
            "has_high_risk": outcome["has_high_risk"],
            "risk_level": outcome["risk_level"],
            "pattern_id": state.get("pattern_id", ""),
            "issue_class": state.get("issue_class", ""),
            "repairable": state.get("repairable"),
            "suggestions": suggestions,
            "output_mode": "advice",
        }
        status_log.append({"node": "report", "message": "Repair advice report generated"})
        return {
            "final_report": final_report,
            "status_log": status_log,
        }

    # Patch mode builds the closed-loop report from re-audit results.
    base_text = str(original_vuln)[:500] + str(re_audit_result)[:500]
    system_prompt = FIX_REPORT_SYSTEM
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=fix_report_user_prompt(original_vuln, re_audit_result)),
    ]
    response = invoke_llm(
        app="fix",
        workflow="fix_workflow",
        node="report",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.3,
        max_tokens=1200,
    )
    report_summary = response.content
    outcome = summarize_fix_gate_outcome(state)
    combined_suggestions = list(state.get("suggestions_json", []) or [])
    combined_suggestions.extend(outcome["suggestions"])

    final_report = {
        "vuln_original": original_vuln,
        "fix_patch": fix_patch,
        "re_audit_passed": re_audit_result.get("passed", False),
        "re_audit_detail": re_audit_result,
        "audit_gate_status": state.get("audit_gate_status", ""),
        "audit_gate_summary": state.get("audit_gate_summary"),
        "post_audit_job_id": state.get("post_audit_job_id"),
        "audit_repair_round": state.get("audit_repair_round", 0),
        "audit_repair_history": state.get("audit_repair_history", []),
        "summary": report_summary,
        "verdict": outcome["verdict"],
        "outcome_status": outcome["outcome_status"],
        "has_warnings": outcome["has_warnings"],
        "has_high_risk": outcome["has_high_risk"],
        "risk_level": outcome["risk_level"],
        "pattern_id": state.get("pattern_id", ""),
        "issue_class": state.get("issue_class", ""),
        "repairable": state.get("repairable"),
        "suggestions": combined_suggestions,
        "output_mode": "patch",
    }

    status_log.append({"node": "report", "message": "Closed-loop security report generated"})

    return {
        "final_report": final_report,
        "status_log": status_log,
    }


def route_after_classify(state: FixState) -> str:
    """Classification is advisory; attempts proceed and the audit gate decides."""
    return "analyze_vuln"


def refuse_node(state: FixState) -> dict:
    """Refusal node: record the non-repairable reason and terminate."""
    status_log = state.get("status_log", [])
    reason = state.get("refusal_reason", "not repairable")
    suggestions = state.get("suggestions_json", [])

    status_log.append({"node": "refuse", "message": f"Fix refused: {reason}"})

    return {
        "repairable": False,
        "refusal_reason": reason,
        "final_report": {
            "verdict": "not repairable",
            "refusal_reason": reason,
            "suggestions": suggestions,
            "repairable": False,
        },
        "status_log": status_log,
    }
