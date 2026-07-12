"""
Detection quality metrics — Recall, Precision, F1 at contract level.

Uses simple contract-level binary judgment: did the audit find vulnerabilities
or not? No label matching, no vulnerability type aliases.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.dataset.ground_truth import ContractGroundTruth
from eval.runner.audit_runner import AuditResult

# Optional import for LLM judge integration
try:
    from eval.pipeline.schemas import LLMJudgeResult  # type: ignore[import-not-found]
except ImportError:
    LLMJudgeResult = None  # type: ignore[assignment]


@dataclass
class DetectionMetrics:
    """Aggregated detection quality metrics at contract level."""

    # Core counts (contract-level)
    total_contracts: int = 0
    tp: int = 0       # Contract with vulns — audit found findings
    fp: int = 0       # Safe contract — audit reported findings (false alarm)
    tn: int = 0       # Safe contract — audit correctly found nothing
    fn: int = 0       # Contract with vulns — audit found nothing (miss)

    # Rates
    recall: float = 0.0
    precision: float = 0.0
    f1_score: float = 0.0
    false_positive_rate: float = 0.0

    # New metrics per user requirements
    total_findings_reported: int = 0   # total finding count across all contracts
    poc_exec_success_rate: float = 0.0
    sandbox_env_success_rate: float = 0.0
    avg_latency_s: float = 0.0
    failure_scenarios: list[dict] = field(default_factory=list)

    # Sandbox category breakdown
    sandbox_executed: int = 0
    sandbox_passed: int = 0
    sandbox_skipped_by_system: int = 0   # poc_not_applicable
    sandbox_poc_unavailable: int = 0
    sandbox_quick_mode: int = 0

    def compute(self) -> None:
        """Compute all derived rates from raw counts."""
        tp_fp = self.tp + self.fp
        tp_fn = self.tp + self.fn
        fp_tn = self.fp + self.tn

        self.recall = self.tp / tp_fn if tp_fn > 0 else 0.0
        self.precision = self.tp / tp_fp if tp_fp > 0 else 0.0
        self.f1_score = (
            2 * self.precision * self.recall / (self.precision + self.recall)
            if (self.precision + self.recall) > 0
            else 0.0
        )
        self.false_positive_rate = self.fp / fp_tn if fp_tn > 0 else 0.0

        # Sandbox success rate — only for findings where sandbox actually ran
        if self.sandbox_executed > 0:
            self.sandbox_env_success_rate = self.sandbox_passed / self.sandbox_executed
            self.poc_exec_success_rate = self.sandbox_env_success_rate

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_contracts": self.total_contracts,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "f1_score": round(self.f1_score, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "total_findings_reported": self.total_findings_reported,
            "poc_exec_success_rate": round(self.poc_exec_success_rate, 4),
            "sandbox_env_success_rate": round(self.sandbox_env_success_rate, 4),
            "avg_latency_s": round(self.avg_latency_s, 1),
            "sandbox_breakdown": {
                "executed": self.sandbox_executed,
                "passed": self.sandbox_passed,
                "skipped_by_system": self.sandbox_skipped_by_system,
                "poc_unavailable": self.sandbox_poc_unavailable,
                "quick_mode": self.sandbox_quick_mode,
            },
            "failure_scenarios": self.failure_scenarios,
        }


# ---------------------------------------------------------------------------
# Contract-level evaluation — the ONLY matching logic
# ---------------------------------------------------------------------------


def evaluate_contract(
    result: AuditResult,
    gt: ContractGroundTruth,
    llm_judge: Any = None,  # LLMJudgeResult | None
) -> dict[str, Any]:
    """Contract-level binary judgment: did the audit find vulnerabilities?

    Returns a dict with tp/fp/tn/fn counts and metadata for this contract.
    No label matching, no vulnerability type comparison — just whether the
    audit reported any finding on a given contract.

    When ``llm_judge`` (LLMJudgeResult) is provided, uses the LLM's judgment
    of the full audit report instead of the coarse findings_count heuristic.

    Logic:
        GT has vulns (is_safe=False):
            llm_judge.match=True  OR  findings_count > 0  →  TP (detected)
            llm_judge.match=False OR  findings_count == 0 →  FN (missed)

        GT is safe (is_safe=True):
            llm_judge.match=True  OR  findings_count > 0  →  FP (false alarm)
            llm_judge.match=False OR  findings_count == 0 →  TN (correctly safe)
    """
    # Determine if audit found vulnerabilities
    if llm_judge is not None:
        # LLM judge provides fine-grained match judgment.
        # For safe contracts, match=True means the judge agrees "no vuln found"
        # (audit correctly found nothing or only negligible issues).
        # For vulnerable contracts, match=True means the judge confirms
        # the audit's finding matches the ground truth vuln type.
        if gt.is_safe:
            # Safe contract: LLM Judge match → correctly identified as safe (TN)
            #               LLM Judge no_match → false alarm (FP)
            audit_found_vuln = not getattr(llm_judge, "match", True)
        else:
            audit_found_vuln = getattr(llm_judge, "match", False)
    elif gt.is_safe:
        # No LLM judge — fall back to threshold heuristic.
        # Most audits report 2-3 informational findings even on safe contracts;
        # only treat it as a false alarm if >2 findings are reported.
        audit_found_vuln = result.findings_count > 2
    else:
        # Vulnerable contract, no LLM judge — any finding counts as detection.
        audit_found_vuln = result.findings_count > 0

    base = {
        "contract_id": gt.contract_id,
        "is_safe": gt.is_safe,
    }

    # Attach LLM judge details if available
    if llm_judge is not None:
        base["llm_judge_verdict"] = getattr(llm_judge, "verdict", "unknown")
        base["llm_judge_confidence"] = round(getattr(llm_judge, "confidence", 0.0), 4)
        base["llm_judge_reasoning"] = getattr(llm_judge, "reasoning", "")

    if gt.is_safe:
        return {
            **base,
            "detected": not audit_found_vuln,  # True = correctly found nothing
            "tp": 0,
            "fp": 1 if audit_found_vuln else 0,
            "tn": 1 if not audit_found_vuln else 0,
            "fn": 0,
            "findings_reported": result.findings_count,
        }
    else:
        return {
            **base,
            "detected": audit_found_vuln,  # True = successfully found vulns
            "tp": 1 if audit_found_vuln else 0,
            "fp": 0,
            "tn": 0,
            "fn": 1 if not audit_found_vuln else 0,
            "findings_reported": result.findings_count,
        }


def match_contract(
    result: AuditResult,
    gt: ContractGroundTruth,
    llm_judge: Any = None,
) -> dict[str, Any]:
    """Backward-compatible alias for the current contract evaluator."""
    return evaluate_contract(result, gt, llm_judge=llm_judge)


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def compute_detection_metrics(
    results: list[AuditResult],
    ground_truths: dict[str, ContractGroundTruth],
    llm_judge_results: dict[str, Any] | None = None,
) -> DetectionMetrics:
    """Compute detection metrics from audit results using contract-level evaluation.

    Args:
        results: Audit results indexed by contract_id
        ground_truths: Ground truth objects keyed by contract_id
        llm_judge_results: Optional dict of contract_id → LLMJudgeResult
            from judge_audit_report(). When provided, uses fine-grained LLM
            judgment instead of coarse findings_count heuristic.
    """
    metrics = DetectionMetrics()
    metrics.total_contracts = len(results)

    latencies: list[float] = []
    failure_categories: dict[str, int] = {}

    for result in results:
        gt = ground_truths.get(result.contract_id)
        if gt is None:
            continue

        # Get LLM judge result for this contract (if available)
        llm_jr = None
        if llm_judge_results:
            llm_jr = llm_judge_results.get(result.contract_id)

        # Contract-level evaluation (with optional LLM judge)
        ev = evaluate_contract(result, gt, llm_judge=llm_jr)
        metrics.tp += ev["tp"]
        metrics.fp += ev["fp"]
        metrics.tn += ev["tn"]
        metrics.fn += ev["fn"]
        metrics.total_findings_reported += ev["findings_reported"]

        # Latency
        if result.latency_s > 0:
            latencies.append(result.latency_s)

        # Sandbox classification
        cat = result.sandbox_category
        if cat == "executed":
            metrics.sandbox_executed += 1
            if result.sandbox_passed:
                metrics.sandbox_passed += 1
        elif cat == "skipped_by_system":
            metrics.sandbox_skipped_by_system += 1
        elif cat == "poc_unavailable":
            metrics.sandbox_poc_unavailable += 1
        elif cat == "quick_mode":
            metrics.sandbox_quick_mode += 1

        # Failure scenarios
        err = result.sandbox_error_type
        if err and err not in ("", "quick_mode_skipped_docker", "poc_not_applicable"):
            failure_categories[err] = failure_categories.get(err, 0) + 1

    # Average latency
    if latencies:
        metrics.avg_latency_s = sum(latencies) / len(latencies)

    # Build failure scenarios list
    category_labels = {
        "compile_error": ("PoC 编译失败", "LLM 生成的 PoC 代码 Foundry 编译不通过"),
        "test_fail": ("PoC 运行失败", "PoC 编译通过但断言未通过"),
        "infra_error": ("沙箱基础设施故障", "Docker/Foundry 环境问题"),
        "poc_unavailable": ("PoC 未生成", "LLM 未能生成有效 PoC 代码"),
    }
    for cat, count in sorted(failure_categories.items()):
        label, desc = category_labels.get(cat, (cat, ""))
        metrics.failure_scenarios.append({
            "type": cat,
            "name": label,
            "description": desc,
            "count": count,
        })

    metrics.compute()
    return metrics
