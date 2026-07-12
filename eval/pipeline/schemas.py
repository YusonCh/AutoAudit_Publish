"""
eval/pipeline/schemas.py — Data models for step-by-step evaluation pipeline.

Defines dataclasses for every stage's output, per-case results, and aggregate
metrics. All models are JSON-serializable via dataclasses.asdict().
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Pipeline stage definitions
# ---------------------------------------------------------------------------

PIPELINE_STAGES: list[str] = [
    "stage0_input",
    "stage1_kg",
    "stage2_rag",
    "stage3_llm_classifier",
    "stage4_llm_judge",
    "stage5_sandbox",
]

STAGE_LABELS: dict[str, str] = {
    "stage0_input": "Input Loading",
    "stage1_kg": "Knowledge Graph",
    "stage2_rag": "RAG Retrieval",
    "stage3_llm_classifier": "LLM Classification",
    "stage4_llm_judge": "LLM Judge",
    "stage5_sandbox": "Sandbox PoC",
}

# ---------------------------------------------------------------------------
# Stage output
# ---------------------------------------------------------------------------


@dataclass
class StageOutput:
    """Generic output container for any pipeline stage."""

    stage: str
    status: str  # "success" | "error" | "skipped" | "not_applicable"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_s: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_type: str | None = None  # "compile_error" | "timeout" | "api_error" | ...

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "status": self.status,
            "timestamp": self.timestamp,
            "duration_s": round(self.duration_s, 3),
            "data": self.data,
            "error": self.error,
            "error_type": self.error_type,
        }


# ---------------------------------------------------------------------------
# Ground truth
# ---------------------------------------------------------------------------


@dataclass
class GroundTruthInfo:
    """Ground truth metadata for a test case."""

    vuln_type: str
    protocol: str = "Unknown"
    is_safe: bool = False
    severity: str = "high"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "vuln_type": self.vuln_type,
            "protocol": self.protocol,
            "is_safe": self.is_safe,
            "severity": self.severity,
            "description": self.description,
        }


# ---------------------------------------------------------------------------
# LLM Judge result
# ---------------------------------------------------------------------------


@dataclass
class LLMJudgeResult:
    """Result of LLM-based semantic vulnerability type comparison."""

    case_id: int
    judge_model: str = ""
    # The core verdict
    match: bool = False
    verdict: str = "no_match"  # "exact_match" | "semantic_match" | "partial_match" | "no_match"
    confidence: float = 0.0
    reasoning: str = ""
    # What was compared
    detected_type: str = ""
    ground_truth_type: str = ""
    # Metadata
    token_usage: dict[str, int] = field(default_factory=lambda: {"input": 0, "output": 0})
    latency_s: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "judge_model": self.judge_model,
            "match": self.match,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "reasoning": self.reasoning,
            "detected_type": self.detected_type,
            "ground_truth_type": self.ground_truth_type,
            "token_usage": self.token_usage,
            "latency_s": round(self.latency_s, 3),
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Per-case result (contains all stages + judge + summary)
# ---------------------------------------------------------------------------


@dataclass
class PerCaseResult:
    """Complete evaluation result for a single test case."""

    case_id: int
    name: str
    ground_truth: GroundTruthInfo = field(default_factory=lambda: GroundTruthInfo(vuln_type=""))
    source_code: str = ""
    # All pipeline stages
    stages: dict[str, StageOutput] = field(default_factory=dict)
    # LLM Judge (the final arbiter)
    llm_judge: LLMJudgeResult | None = None
    # Which models were used
    audit_model: str = ""
    judge_model: str = ""
    # Summary
    overall_match: bool = False
    total_duration_s: float = 0.0
    pipeline_path: str = ""  # e.g. "kg->rag->llm_simple->judge"
    # Metadata
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "name": self.name,
            "ground_truth": self.ground_truth.to_dict(),
            "source_code": self.source_code,
            "stages": {k: v.to_dict() for k, v in self.stages.items()},
            "llm_judge": self.llm_judge.to_dict() if self.llm_judge else None,
            "audit_model": self.audit_model,
            "judge_model": self.judge_model,
            "overall_match": self.overall_match,
            "total_duration_s": round(self.total_duration_s, 1),
            "pipeline_path": self.pipeline_path,
            "timestamp": self.timestamp,
            "errors": self.errors,
        }


# ---------------------------------------------------------------------------
# Aggregate metrics across all cases
# ---------------------------------------------------------------------------


@dataclass
class AggregateMetrics:
    """Aggregated metrics from running all test cases through the pipeline."""

    # Basic counts
    total_cases: int = 0
    cases_with_errors: int = 0

    # Stage success rates
    stage_success_rates: dict[str, dict[str, Any]] = field(default_factory=dict)
    # stage_name → {total, success, error, skipped, success_rate, avg_duration_s}

    # LLM Judge statistics
    judge_stats: dict[str, Any] = field(default_factory=dict)
    # {
    #   total_judged: int,
    #   exact_match: int, semantic_match: int, partial_match: int, no_match: int,
    #   match_rate: float,           # (exact + semantic + partial) / total
    #   strict_match_rate: float,    # (exact + semantic) / total
    #   avg_confidence: float,
    #   by_vuln_type: {type: {match_rate, count}},
    # }

    # Sandbox statistics
    sandbox_stats: dict[str, Any] = field(default_factory=dict)
    # {
    #   total_attempted: int,
    #   poc_generated: int,
    #   compile_success: int,
    #   test_passed: int,
    #   compile_rate: float,
    #   runtime_rate: float,
    #   avg_iterations: float,
    #   by_error_type: {type: count},
    #   feedback_improvements: int,
    # }

    # 8 Core metrics
    core_metrics: dict[str, Any] = field(default_factory=dict)
    # {
    #   total_contracts: int,
    #   detected_vulns_count: int,
    #   poc_exec_success_rate: float,
    #   false_positives: int,
    #   false_negatives: int,
    #   sandbox_env_success_rate: float,
    #   avg_execution_time_s: float,
    #   failure_scenarios: [...],
    # }

    # Per-type breakdown
    by_vuln_type: dict[str, dict[str, Any]] = field(default_factory=dict)
    # vuln_type → {count, match_count, match_rate, avg_confidence, sandbox_rate}

    # Limitation categories
    limitations: dict[str, Any] = field(default_factory=dict)
    # {
    #   rag_blind_spots: [...],
    #   poc_compile_failures: [...],
    #   sandbox_timeouts: [...],
    #   false_positives_list: [...],
    #   missed_vulnerabilities: [...],
    #   needs_manual_review: [...],
    # }

    # Timing
    total_duration_s: float = 0.0
    avg_per_case_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "cases_with_errors": self.cases_with_errors,
            "stage_success_rates": self.stage_success_rates,
            "judge_stats": self.judge_stats,
            "sandbox_stats": self.sandbox_stats,
            "core_metrics": self.core_metrics,
            "by_vuln_type": self.by_vuln_type,
            "limitations": self.limitations,
            "total_duration_s": round(self.total_duration_s, 1),
            "avg_per_case_s": round(self.avg_per_case_s, 1),
        }
