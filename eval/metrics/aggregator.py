"""
Weighted composite score aggregator — combines all evaluation dimensions
into a single 0-100 score with PASS/FAIL verdict per threshold.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.config import COMPOSITE_WEIGHTS, THRESHOLDS
from eval.metrics.detection import DetectionMetrics
from eval.metrics.fix_quality import FixQualityMetrics
from eval.metrics.performance import PerformanceMetrics


@dataclass
class CompositeScore:
    """Composite evaluation score with per-dimension breakdown."""

    # Dimension scores (0-1)
    detection_score: float = 0.0
    fix_score: float = 0.0
    sandbox_score: float = 0.0
    performance_score: float = 0.0

    # Weighted total (0-100)
    total_score: float = 0.0

    # Verdicts
    verdict: str = "FAIL"            # PASS | PARTIAL | FAIL
    verdict_details: list[str] = field(default_factory=list)

    # Per-threshold results
    threshold_results: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detection_score": round(self.detection_score, 4),
            "fix_score": round(self.fix_score, 4),
            "sandbox_score": round(self.sandbox_score, 4),
            "performance_score": round(self.performance_score, 4),
            "total_score": round(self.total_score, 2),
            "verdict": self.verdict,
            "verdict_details": self.verdict_details,
            "threshold_results": {
                k: {
                    "actual": round(v["actual"], 4),
                    "threshold": v["threshold"],
                    "pass": v["pass"],
                }
                for k, v in self.threshold_results.items()
            },
        }


def _check_threshold(name: str, actual: float) -> dict[str, Any]:
    """Check a single metric against its threshold."""
    threshold = THRESHOLDS.get(name, 0.0)
    # For regression_rate, lower is better
    if "regression" in name or "false_positive" in name:
        passed = actual <= threshold
    else:
        passed = actual >= threshold
    return {"actual": actual, "threshold": threshold, "pass": passed}


def compute_composite(
    detection: DetectionMetrics,
    fix: FixQualityMetrics,
    perf: PerformanceMetrics,
) -> CompositeScore:
    """Compute the weighted composite evaluation score."""
    cs = CompositeScore()

    # --- Detection score (0-1) ---
    cs.detection_score = (
        detection.f1_score * 0.40
        + detection.recall * 0.35
        + (1.0 - detection.false_positive_rate) * 0.25
    )

    # --- Fix score (0-1) ---
    cs.fix_score = (
        fix.fix_correctness * 0.40
        + fix.sandbox_fix_correctness * 0.30
        + fix.first_pass_rate * 0.15
        + (1.0 - min(fix.regression_rate * 2, 1.0)) * 0.15
    )

    # --- Sandbox score (0-1) ---
    cs.sandbox_score = (
        perf.poc_compile_rate * 0.50
        + perf.poc_runtime_rate * 0.50
    )

    # --- Performance score (0-1) — inverse of latency ratio to threshold ---
    p95_ratio = min(
        perf.audit_latency_p95 / max(THRESHOLDS.get("audit_latency_p95_s", 120.0), 1.0),
        2.0,
    )
    cs.performance_score = (
        max(0.0, (2.0 - p95_ratio) / 2.0) * 0.70
        + (perf.audit_succeeded / max(perf.audit_total, 1)) * 0.30
    )

    # --- Weighted total ---
    weights = COMPOSITE_WEIGHTS
    cs.total_score = (
        cs.detection_score * weights["detection"]
        + cs.sandbox_score * weights["sandbox"]
        + cs.performance_score * weights["performance"]
    ) * 100

    # --- Threshold checks ---
    checks = [
        ("detection_recall", detection.recall),
        ("detection_precision", detection.precision),
        ("detection_f1", detection.f1_score),
        ("poc_compile_rate", perf.poc_compile_rate),
        ("poc_runtime_rate", perf.poc_runtime_rate),
        ("audit_latency_p95_s", perf.audit_latency_p95),
    ]

    passed = 0
    failed = 0
    for name, value in checks:
        result = _check_threshold(name, value)
        cs.threshold_results[name] = result
        if result["pass"]:
            passed += 1
        else:
            failed += 1
            cs.verdict_details.append(
                f"{name}: {value:.3f} vs threshold {result['threshold']}"
            )

    if failed == 0:
        cs.verdict = "PASS"
    elif failed <= 3 and cs.total_score >= 50:
        cs.verdict = "PARTIAL"
    else:
        cs.verdict = "FAIL"

    return cs
