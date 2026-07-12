"""
Performance metrics — latency, token usage, retry counts, resource efficiency.

Measures both audit and fix pipeline performance.
"""

from __future__ import annotations

import statistics
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.runner.audit_runner import AuditResult
from eval.runner.fix_runner import FixResult


@dataclass
class PerformanceMetrics:
    """Aggregated performance metrics for agent evaluation."""

    # --- Audit performance ---
    audit_total: int = 0
    audit_succeeded: int = 0
    audit_failed: int = 0

    # Audit latency (seconds)
    audit_latency_avg: float = 0.0
    audit_latency_p50: float = 0.0
    audit_latency_p95: float = 0.0
    audit_latency_p99: float = 0.0
    audit_latency_min: float = 0.0
    audit_latency_max: float = 0.0

    # Audit sandbox stats
    audit_sandbox_ran: int = 0
    audit_sandbox_passed: int = 0

    # Sandbox error type breakdown
    sandbox_compile_errors: int = 0
    sandbox_test_failures: int = 0
    sandbox_infra_errors: int = 0
    sandbox_poc_unavailable: int = 0
    sandbox_skipped_quick_mode: int = 0

    # --- Fix performance ---
    fix_total: int = 0
    fix_succeeded: int = 0
    fix_failed: int = 0

    # Fix latency (seconds)
    fix_latency_avg: float = 0.0
    fix_latency_p50: float = 0.0
    fix_latency_p95: float = 0.0
    fix_latency_p99: float = 0.0
    fix_latency_min: float = 0.0
    fix_latency_max: float = 0.0

    # Token usage (estimated from event logs; API doesn't expose exact token counts)
    # We track LLM call counts as a proxy
    avg_llm_calls_per_audit: float = 0.0
    avg_llm_calls_per_fix: float = 0.0

    # --- Self-healing ---
    # poc_compile_* tracks sandbox attempts where PoC was actually compiled
    poc_compile_attempts: int = 0
    poc_compile_success: int = 0   # PoC compiled without errors
    poc_compile_rate: float = 0.0
    # poc_runtime_* tracks whether the compiled PoC actually passed forge tests
    poc_runtime_success: int = 0    # PoC compiled AND assertions passed
    poc_runtime_rate: float = 0.0

    # --- Composite ---
    composite_score: float = 0.0  # 0-1 normalized performance score

    def compute(self) -> None:
        # Compute rates
        if self.poc_compile_attempts > 0:
            self.poc_compile_rate = self.poc_compile_success / self.poc_compile_attempts
        if self.poc_compile_success > 0:
            self.poc_runtime_rate = self.poc_runtime_success / self.poc_compile_success

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_total": self.audit_total,
            "audit_succeeded": self.audit_succeeded,
            "audit_failed": self.audit_failed,
            "audit_success_rate": round(
                self.audit_succeeded / max(1, self.audit_total), 4
            ),
            "audit_latency_avg_s": round(self.audit_latency_avg, 1),
            "audit_latency_p50_s": round(self.audit_latency_p50, 1),
            "audit_latency_p95_s": round(self.audit_latency_p95, 1),
            "audit_latency_p99_s": round(self.audit_latency_p99, 1),
            "audit_latency_min_s": round(self.audit_latency_min, 1),
            "audit_latency_max_s": round(self.audit_latency_max, 1),
            "audit_sandbox_ran": self.audit_sandbox_ran,
            "audit_sandbox_passed": self.audit_sandbox_passed,
            "sandbox_error_breakdown": {
                "compile_errors": self.sandbox_compile_errors,
                "test_failures": self.sandbox_test_failures,
                "infra_errors": self.sandbox_infra_errors,
                "poc_unavailable": self.sandbox_poc_unavailable,
                "skipped_quick_mode": self.sandbox_skipped_quick_mode,
            },
            "fix_total": self.fix_total,
            "fix_succeeded": self.fix_succeeded,
            "fix_failed": self.fix_failed,
            "fix_success_rate": round(
                self.fix_succeeded / max(1, self.fix_total), 4
            ),
            "fix_latency_avg_s": round(self.fix_latency_avg, 1),
            "fix_latency_p50_s": round(self.fix_latency_p50, 1),
            "fix_latency_p95_s": round(self.fix_latency_p95, 1),
            "fix_latency_p99_s": round(self.fix_latency_p99, 1),
            "fix_latency_min_s": round(self.fix_latency_min, 1),
            "fix_latency_max_s": round(self.fix_latency_max, 1),
            "avg_llm_calls_per_audit": round(self.avg_llm_calls_per_audit, 1),
            "avg_llm_calls_per_fix": round(self.avg_llm_calls_per_fix, 1),
            "poc_compile_rate": round(self.poc_compile_rate, 4),
            "poc_runtime_rate": round(self.poc_runtime_rate, 4),
            "composite_score": round(self.composite_score, 4),
        }


def _percentile(sorted_values: list[float], p: float) -> float:
    if not sorted_values:
        return 0.0
    k = (len(sorted_values) - 1) * p / 100
    f = int(k)
    c = k - f
    if f + 1 < len(sorted_values):
        return sorted_values[f] + c * (sorted_values[f + 1] - sorted_values[f])
    return sorted_values[f]


def _count_llm_calls(events: list[dict]) -> int:
    """Estimate LLM call count from audit events."""
    count = 0
    for evt in events:
        msg = str(evt.get("message", "")).lower()
        if any(kw in msg for kw in ("llm", "openai", "chat", "invoke_llm", "completion")):
            count += 1
        payload = evt.get("payload_json", {})
        if isinstance(payload, dict):
            if payload.get("llm_call") or payload.get("model"):
                count += 1
    return count


def compute_performance_metrics(
    audit_results: list[AuditResult] | None = None,
    fix_results: list[FixResult] | None = None,
) -> PerformanceMetrics:
    """Compute performance metrics from audit and fix results."""
    audit_results = audit_results or []
    fix_results = fix_results or []

    m = PerformanceMetrics()
    m.audit_total = len(audit_results)
    m.fix_total = len(fix_results)

    # --- Audit stats ---
    audit_latencies: list[float] = []
    total_llm_audit = 0
    llm_audit_count = 0

    for r in audit_results:
        if r.success:
            m.audit_succeeded += 1
        elif r.status in ("failed", "cancelled", "timeout", "error"):
            m.audit_failed += 1

        if r.latency_s > 0:
            audit_latencies.append(r.latency_s)

        if r.sandbox_ran:
            m.audit_sandbox_ran += 1
            if r.sandbox_passed:
                m.audit_sandbox_passed += 1

            # Sandbox error type breakdown
            err_type = r.sandbox_error_type
            if err_type == "compile_error":
                m.sandbox_compile_errors += 1
            elif err_type == "test_fail":
                m.sandbox_test_failures += 1
            elif err_type in ("infra_error", "mcp_error"):
                m.sandbox_infra_errors += 1
            elif err_type in ("poc_unavailable", "poc_not_applicable"):
                m.sandbox_poc_unavailable += 1
            elif err_type == "quick_mode_skipped_docker":
                m.sandbox_skipped_quick_mode += 1

        # LLM calls from events
        llm_calls = _count_llm_calls(r.events)
        if llm_calls > 0:
            total_llm_audit += llm_calls
            llm_audit_count += 1

        # Self-healing stats from final_report
        report = r.final_report
        attempts = report.get("sandbox_attempts", 0)
        sandbox_err = report.get("sandbox_error_type") or ""
        sandbox_success = bool(report.get("sandbox_success"))
        if isinstance(attempts, (int, float)) and attempts > 0:
            m.poc_compile_attempts += int(attempts)
            # Compile success = sandbox ran and error was NOT a compile error
            # (test_fail means compilation succeeded but assertions failed)
            compiled = sandbox_success or sandbox_err == "test_fail"
            if compiled:
                m.poc_compile_success += 1
            # Runtime success = sandbox actually passed
            if sandbox_success:
                m.poc_runtime_success += 1
    # Audit latencies
    if audit_latencies:
        sorted_lat = sorted(audit_latencies)
        m.audit_latency_avg = statistics.mean(sorted_lat)
        m.audit_latency_p50 = _percentile(sorted_lat, 50)
        m.audit_latency_p95 = _percentile(sorted_lat, 95)
        m.audit_latency_p99 = _percentile(sorted_lat, 99)
        m.audit_latency_min = min(sorted_lat)
        m.audit_latency_max = max(sorted_lat)

    if llm_audit_count > 0:
        m.avg_llm_calls_per_audit = total_llm_audit / llm_audit_count

    # --- Fix stats ---
    fix_latencies: list[float] = []
    total_llm_fix = 0
    llm_fix_count = 0

    for r in fix_results:
        if r.success:
            m.fix_succeeded += 1
        elif r.status in ("failed", "cancelled", "timeout", "error"):
            m.fix_failed += 1

        if r.latency_s > 0:
            fix_latencies.append(r.latency_s)

    if fix_latencies:
        sorted_fix = sorted(fix_latencies)
        m.fix_latency_avg = statistics.mean(sorted_fix)
        m.fix_latency_p50 = _percentile(sorted_fix, 50)
        m.fix_latency_p95 = _percentile(sorted_fix, 95)
        m.fix_latency_p99 = _percentile(sorted_fix, 99)
        m.fix_latency_min = min(sorted_fix)
        m.fix_latency_max = max(sorted_fix)

    m.compute()
    return m
