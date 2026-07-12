"""
Limitations & failure analysis tracker — categorises every failure scenario
encountered during evaluation so the final report can surface concrete weaknesses.

Tracks:
    - RAG retrieval failures (no relevant context found)
    - PoC compilation failures (Foundry compile errors)
    - Sandbox execution timeouts
    - False positive alerts (agent reports non-existent vulns)
    - Missed vulnerabilities (false negatives with root-cause guess)
    - Manual review cases (contracts flagged as needing human intervention)
    - API / infrastructure errors
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
if str(_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(_EVAL_DIR))

from eval.dataset.ground_truth import ContractGroundTruth
from eval.runner.audit_runner import AuditResult


# ---------------------------------------------------------------------------
# Failure categories
# ---------------------------------------------------------------------------

@dataclass
class FailureRecord:
    """A single categorised failure or limitation observed during evaluation."""

    contract_id: str
    category: str
    # Categories:
    #   "rag_miss"            — RAG retrieval returned no useful context
    #   "rag_irrelevant"      — RAG returned context but it was irrelevant
    #   "poc_compile_fail"    — PoC code failed to compile in Foundry
    #   "poc_runtime_fail"    — PoC compiled but did not trigger the vuln
    #   "sandbox_timeout"     — Sandbox execution exceeded time limit
    #   "false_positive"      — Agent reported a vuln that does not exist
    #   "false_negative"      — Agent missed a real vulnerability
    #   "manual_review"       — Contract requires human review
    #   "solc_version"        — Old Solidity version caused tooling issues
    #   "api_error"           — API call failed (network, auth, server error)
    #   "timeout"             — Audit job timed out
    #   "empty_response"      — Agent returned no meaningful output
    #   "low_confidence"      — Agent flagged result as low confidence
    vulnerability_type: str = ""
    severity: str = ""
    detail: str = ""
    suggested_fix: str = ""  # what could improve this scenario

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "category": self.category,
            "vulnerability_type": self.vulnerability_type,
            "severity": self.severity,
            "detail": self.detail,
            "suggested_fix": self.suggested_fix,
        }


@dataclass
class LimitationsReport:
    """Aggregated limitations & failure analysis."""

    total_failures: int = 0
    by_category: dict[str, list[FailureRecord]] = field(default_factory=dict)
    by_vuln_type: dict[str, int] = field(default_factory=dict)

    # Summary counts
    rag_failures: int = 0
    poc_compile_failures: int = 0
    poc_runtime_failures: int = 0
    sandbox_timeouts: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    manual_review_cases: int = 0
    api_errors: int = 0
    audit_timeouts: int = 0

    # Detailed lists for report
    missed_vulns_detail: list[dict[str, Any]] = field(default_factory=list)
    false_alarms_detail: list[dict[str, Any]] = field(default_factory=list)
    infrastructure_failures: list[dict[str, Any]] = field(default_factory=list)

    def add(self, record: FailureRecord) -> None:
        self.total_failures += 1
        self.by_category.setdefault(record.category, []).append(record)
        if record.vulnerability_type:
            self.by_vuln_type[record.vulnerability_type] = \
                self.by_vuln_type.get(record.vulnerability_type, 0) + 1

        # Update summary counters
        cat = record.category
        if cat in ("rag_miss", "rag_irrelevant"):
            self.rag_failures += 1
        elif cat == "poc_compile_fail":
            self.poc_compile_failures += 1
        elif cat == "poc_runtime_fail":
            self.poc_runtime_failures += 1
        elif cat == "sandbox_timeout":
            self.sandbox_timeouts += 1
        elif cat == "false_positive":
            self.false_positives += 1
            self.false_alarms_detail.append(record.to_dict())
        elif cat == "false_negative":
            self.false_negatives += 1
            self.missed_vulns_detail.append(record.to_dict())
        elif cat == "manual_review":
            self.manual_review_cases += 1
        elif cat in ("api_error", "timeout", "empty_response"):
            self.api_errors += 1
            self.infrastructure_failures.append(record.to_dict())
        if cat == "timeout":
            self.audit_timeouts += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_failures": self.total_failures,
            "summary": {
                "rag_failures": self.rag_failures,
                "poc_compile_failures": self.poc_compile_failures,
                "poc_runtime_failures": self.poc_runtime_failures,
                "sandbox_timeouts": self.sandbox_timeouts,
                "false_positives": self.false_positives,
                "false_negatives": self.false_negatives,
                "manual_review_cases": self.manual_review_cases,
                "api_errors": self.api_errors,
                "audit_timeouts": self.audit_timeouts,
            },
            "by_category": {
                cat: [r.to_dict() for r in records]
                for cat, records in sorted(self.by_category.items())
            },
            "by_vuln_type": dict(sorted(self.by_vuln_type.items())),
            "missed_vulns_detail": self.missed_vulns_detail,
            "false_alarms_detail": self.false_alarms_detail,
            "infrastructure_failures": self.infrastructure_failures,
        }

    def summary_text(self) -> list[str]:
        """Return a human-readable summary of key limitations."""
        lines: list[str] = []
        if self.rag_failures > 0:
            lines.append(
                f"- **RAG 检索不足** ({self.rag_failures} 例): "
                f"知识库未能提供相关上下文，LLM 仅依赖训练数据进行判断"
            )
        if self.poc_compile_failures > 0:
            lines.append(
                f"- **PoC 编译失败** ({self.poc_compile_failures} 例): "
                f"LLM 生成的 PoC 代码无法通过 Foundry 编译，可能是 Solidity 版本不兼容或语法错误"
            )
        if self.poc_runtime_failures > 0:
            lines.append(
                f"- **PoC 运行失败** ({self.poc_runtime_failures} 例): "
                f"PoC 编译通过但未能触发漏洞，漏洞复现逻辑有误"
            )
        if self.sandbox_timeouts > 0:
            lines.append(
                f"- **沙箱执行超时** ({self.sandbox_timeouts} 例): "
                f"Foundry 测试执行超出时间限制，可能是无限循环或 Gas 不足"
            )
        if self.false_positives > 0:
            lines.append(
                f"- **误报告警** ({self.false_positives} 例): "
                f"Agent 报告了不存在的漏洞，可能因代码模式误判"
            )
        if self.false_negatives > 0:
            lines.append(
                f"- **漏洞遗漏** ({self.false_negatives} 例): "
                f"Agent 未能检出已知漏洞，可能存在检测盲区"
            )
        if self.manual_review_cases > 0:
            lines.append(
                f"- **需人工审核** ({self.manual_review_cases} 例): "
                f"合约逻辑复杂或检测置信度低，需要安全专家介入确认"
            )
        if self.api_errors > 0:
            lines.append(
                f"- **系统故障** ({self.api_errors} 例): "
                f"API 调用失败、超时或返回空响应，影响评估流程"
            )
        return lines


# ---------------------------------------------------------------------------
# Analysis functions
# ---------------------------------------------------------------------------

def analyze_limitations(
    audit_results: list[AuditResult],
    ground_truths: dict[str, ContractGroundTruth],
) -> LimitationsReport:
    """Analyse audit results and produce a categorised limitations report."""

    report = LimitationsReport()

    for ar in audit_results:
        gt = ground_truths.get(ar.contract_id)
        cid = ar.contract_id

        # --- Infrastructure / API errors ---
        if ar.status in ("error",) and ar.error:
            report.add(FailureRecord(
                contract_id=cid,
                category="api_error",
                detail=f"API error: {ar.error[:300]}",
            ))
            continue

        if ar.status == "timeout":
            report.add(FailureRecord(
                contract_id=cid,
                category="timeout",
                detail=f"Audit job timed out after {ar.latency_s:.0f}s",
            ))
            continue

        if ar.status == "failed":
            report.add(FailureRecord(
                contract_id=cid,
                category="api_error",
                detail="Audit job reported failure status",
            ))
            continue

        # --- Empty / low-confidence responses ---
        if not ar.vuln_type_detected or ar.vuln_type_detected == ["unknown"]:
            if gt and gt.vulnerabilities:
                # It had vulns but nothing was detected → potential false negative
                for v in gt.vulnerabilities:
                    reason = _guess_miss_reason(gt, v, ar)
                    report.add(FailureRecord(
                        contract_id=cid,
                        category="false_negative",
                        vulnerability_type=v.vuln_type,
                        severity=v.severity,
                        detail=reason,
                        suggested_fix=_suggest_improvement(v.vuln_type, "miss"),
                    ))
            continue

        if not gt:
            # No ground truth — can't classify further
            continue

        # --- Contract-level detection matching ---
        findings_count = ar.findings_count

        # False negatives: vulnerable contract but audit found nothing
        if not gt.is_safe and findings_count == 0:
            for v in gt.vulnerabilities:
                reason = _guess_miss_reason(gt, v, ar)
                report.add(FailureRecord(
                    contract_id=cid,
                    category="false_negative",
                    vulnerability_type=v.vuln_type,
                    severity=v.severity,
                    detail=reason,
                    suggested_fix=_suggest_improvement(v.vuln_type, "miss"),
                ))

        # False positives: safe contract but audit reported findings
        if gt.is_safe and findings_count > 0:
            report.add(FailureRecord(
                contract_id=cid,
                category="false_positive",
                detail=f"Safe contract, but audit reported {findings_count} finding(s)",
                suggested_fix=_suggest_improvement("unknown", "fp"),
            ))

        # --- PoC / Sandbox failures from events ---
        _check_sandbox_events(ar, gt, report)

        # --- RAG-specific checks ---
        if gt and gt.has_rag_weakness():
            if findings_count == 0:
                report.add(FailureRecord(
                    contract_id=cid,
                    category="rag_miss",
                    detail=f"RAG knowledge base has no relevant context for this pattern",
                ))

        # --- Manual review cases ---
        if gt and gt.needs_manual_review():
            report.add(FailureRecord(
                contract_id=cid,
                category="manual_review",
                detail=gt.audit_notes or "Contract flagged as needing manual review",
            ))

    return report


def _check_sandbox_events(
    ar: AuditResult, gt: ContractGroundTruth, report: LimitationsReport
) -> None:
    """Inspect audit events for sandbox/PoC failures.

    Uses the sandbox_error_type from final_report for accurate classification
    instead of guessing from event text keywords.
    """
    cid = ar.contract_id
    sandbox = ar.final_report.get("sandbox_success")
    error_type = ar.final_report.get("sandbox_error_type") or ""

    # Classify by actual error_type from sandbox execution
    if error_type == "compile_error":
        test_summary = ar.final_report.get("sandbox_test_summary") or ""
        stderr = str(ar.final_report.get("sandbox_stderr", ""))[:300]
        report.add(FailureRecord(
            contract_id=cid,
            category="poc_compile_fail",
            detail=f"PoC compilation error: {test_summary or stderr or 'Unknown compilation error'}",
            suggested_fix="Improve PoC code generation; check Solidity version compatibility and import paths",
        ))
    elif error_type == "test_fail":
        test_summary = ar.final_report.get("sandbox_test_summary") or ""
        report.add(FailureRecord(
            contract_id=cid,
            category="poc_runtime_fail",
            detail=f"PoC compiled but forge test assertions failed: {test_summary or 'No test summary available'}",
            suggested_fix="Review exploit logic; the PoC compiles but does not successfully trigger the vulnerability",
        ))
    elif error_type in ("infra_error", "mcp_error"):
        stderr = str(ar.final_report.get("sandbox_stderr", ""))[:300]
        report.add(FailureRecord(
            contract_id=cid,
            category="api_error",
            detail=f"Sandbox infrastructure error ({error_type}): {stderr}",
            suggested_fix="Check Docker availability, sandbox image, and Foundry installation",
        ))
    elif error_type in ("poc_unavailable", "poc_not_applicable"):
        report.add(FailureRecord(
            contract_id=cid,
            category="poc_compile_fail",
            detail=f"PoC not available for sandbox execution: {error_type}",
            suggested_fix="Ensure auditor generates executable PoC code",
        ))
    elif sandbox is False:
        # Fallback: sandbox failed but error_type is unknown or empty
        events_text = " ".join(
            str(e.get("message", "")) + " " + str(e.get("payload_json", {}))
            for e in ar.events
        ).lower()

        if "timeout" in events_text:
            report.add(FailureRecord(
                contract_id=cid,
                category="sandbox_timeout",
                detail="Sandbox execution timed out",
                suggested_fix="Increase sandbox timeout or simplify PoC assertions",
            ))
        elif "compile" in events_text and any(
            w in events_text for w in ("error", "fail", "could not")
        ):
            report.add(FailureRecord(
                contract_id=cid,
                category="poc_compile_fail",
                detail="PoC compilation error detected in audit events (error_type unavailable)",
                suggested_fix="Improve PoC code generation; consider Solidity version pinning",
            ))
        else:
            report.add(FailureRecord(
                contract_id=cid,
                category="poc_runtime_fail",
                detail="PoC sandbox execution failed (specific error type unavailable)",
                suggested_fix="Check sandbox logs for detailed error information",
            ))


def _guess_miss_reason(
    gt: ContractGroundTruth,
    vuln: Any,  # VulnAnnotation
    ar: AuditResult,
) -> str:
    """Guess why a vulnerability was missed."""
    reasons: list[str] = []

    if gt.has_rag_weakness():
        reasons.append("RAG knowledge base lacks relevant context for this pattern")
    if vuln.difficulty == "hard":
        reasons.append("vulnerability pattern is classified as hard-to-detect")
    if gt.uses_old_solc():
        reasons.append(f"old Solidity version ({gt.solidity_version}) may confuse LLM pattern matching")
    if gt.is_edge_case():
        reasons.append("unusual / edge-case pattern")
    if "reentrancy" in vuln.vuln_type and not vuln.rag_relevant:
        reasons.append("cross-function or subtle reentrancy not well covered in training data")

    if not reasons:
        reasons.append(f"LLM failed to identify {vuln.vuln_type} pattern")
    return "; ".join(reasons)


def _suggest_improvement(vuln_type: str, failure_mode: str) -> str:
    """Suggest improvements for a given failure mode."""
    suggestions = {
        "miss": {
            "reentrancy": "Enhance RAG with more cross-function & read-only reentrancy examples",
            "flashloan": "Add Flash Loan attack patterns with price oracle manipulation PoCs",
            "oracle_manipulation": "Include Chainlink staleness + TWAP manipulation scenarios",
            "access_control": "Improve detection of missing/incomplete access control patterns",
            "arithmetic": "Add Solidity <0.8 overflow patterns and unchecked block detection",
            "delegatecall": "Include delegatecall storage collision examples in RAG",
            "weak_randomness": "Add block.timestamp/blockhash manipulation attack scenarios",
            "selfdestruct": "Improve detection of unprotected selfdestruct calls",
            "denial_of_service": "Add Gas griefing & unbounded loop patterns",
            "front_running": "Cover commit-reveal and priority fee manipulation patterns",
            "time_manipulation": "Add block.timestamp dependency exploitation examples",
            "unchecked_low_level_calls": "Improve detection of unvalidated call/delegatecall returns",
        },
        "fp": {
            "reentrancy": "Tighten CEI pattern matching: not all external-call-before-write is exploitable",
            "access_control": "Consider that some contracts intentionally use tx.origin",
            "arithmetic": "Check if SafeMath or Solidity >=0.8.0 is in use before flagging",
        },
    }
    fallback = "Add more diverse training examples and improve pattern specificity"
    return suggestions.get(failure_mode, {}).get(vuln_type, fallback)
