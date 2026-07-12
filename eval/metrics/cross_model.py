"""
Cross-model evaluation — runs the same contracts against multiple LLM backends
and produces side-by-side comparison metrics.

Supported model configurations:
    - Claude models (via Anthropic API)
    - GPT models (via OpenAI API)
    - DeepSeek models (via DeepSeek API)
    - Local / self-hosted models

Each model is compared across four dimensions:
    1. Vulnerability detection quality (Recall, Precision, F1)
    2. Execution success rate (audit completion, sandbox pass)
    3. Response latency (P50, P95, P99)
    4. Token efficiency (lower total token usage is better)
"""

from __future__ import annotations

import json
import math
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
if str(_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(_EVAL_DIR))

from eval.config import API_BASE_URL, API_PASSWORD, API_TIMEOUT_S, API_USERNAME
from eval.dataset.ground_truth import ContractGroundTruth
from eval.runner.audit_runner import AuditResult


# ---------------------------------------------------------------------------
# Model pricing (USD per 1M tokens, input / output)
# Updated 2025-H2 estimates
# ---------------------------------------------------------------------------
# Pricing: USD per 1M tokens (input / output).
# Sources (verified 2025-07):
#   DeepSeek: https://api-docs.deepseek.com/quick_start/pricing
#   SiliconFlow (Kimi/GLM/Qwen): https://siliconflow.cn/models
#   Anthropic: https://www.anthropic.com/pricing
#   OpenAI: https://openai.com/api/pricing/
MODEL_PRICING: dict[str, dict[str, float]] = {
    # --- Anthropic (Claude) ---
    "claude-opus-4-8":       {"input": 15.00, "output": 75.00},
    "claude-sonnet-5":       {"input": 3.00,  "output": 15.00},
    "claude-haiku-4-5":      {"input": 0.80,  "output": 4.00},
    "claude-fable-5":        {"input": 3.00,  "output": 15.00},
    # --- OpenAI (GPT) ---
    "gpt-4o":                {"input": 2.50,  "output": 10.00},
    "gpt-4o-mini":           {"input": 0.15,  "output": 0.60},
    "gpt-4.1":               {"input": 2.00,  "output": 8.00},
    # --- Google (Gemini) ---
    "gemini-2.5-pro":        {"input": 1.25,  "output": 10.00},
    "gemini-2.5-flash":      {"input": 0.15,  "output": 0.60},
    # --- DeepSeek 官方直连 (USD) ---
    "deepseek-v4-pro":       {"input": 0.435, "output": 0.87},
    "deepseek-v3":           {"input": 0.27,  "output": 1.10},
    "deepseek-r1":           {"input": 0.55,  "output": 2.19},
    # --- SiliconFlow 国际站 (Kimi / GLM / Qwen) ---
    "kimi-k2.5":                  {"input": 0.77, "output": 4.00},
    "Pro/moonshotai/Kimi-K2.6":   {"input": 0.77, "output": 4.00},
    "moonshotai/Kimi-K2.7-Code":  {"input": 0.77, "output": 4.00},
    "Pro/zai-org/GLM-5.1":       {"input": 1.40, "output": 4.40},
    "Qwen/Qwen3.5-27B":          {"input": 0.50, "output": 2.00},
    "Qwen/Qwen3.5-122B-A10B":    {"input": 0.70, "output": 2.80},
}


@dataclass
class ModelConfig:
    """Configuration for a single model backend."""

    model_id: str                    # e.g. "claude-sonnet-5", "deepseek-v4-pro"
    provider: str                    # "anthropic" | "openai" | "deepseek" | "google" | "kimi" | ...
    api_endpoint: str = ""
    api_key_env: str = ""            # env var name for API key override
    provider_base_url: str = ""      # provider-specific base URL (e.g. https://api.deepseek.com/v1)
    label: str = ""                  # human-readable label for reports
    max_tokens: int = 8192
    temperature: float = 0.0
    timeout_s: int = 120

    def __post_init__(self) -> None:
        if not self.label:
            self.label = self.model_id
        if not self.api_endpoint:
            self.api_endpoint = API_BASE_URL
        # Set provider base URL defaults
        if not self.provider_base_url:
            _default_bases = {
                "anthropic": "https://api.anthropic.com/v1",
                "openai": "https://api.openai.com/v1",
                "deepseek": "https://api.deepseek.com/v1",
                "google": "https://generativelanguage.googleapis.com/v1beta",
                # kimi / glm / qwen routed through SiliconFlow (硅基流动)
                # for unified API access; set provider_base_url explicitly
                # to override if using official provider endpoints
                "kimi": "https://api.siliconflow.cn/v1",
                "glm": "https://api.siliconflow.cn/v1",
                "qwen": "https://api.siliconflow.cn/v1",
                "siliconflow": "https://api.siliconflow.cn/v1",
            }
            self.provider_base_url = _default_bases.get(self.provider, "")

    @property
    def pricing(self) -> dict[str, float]:
        return MODEL_PRICING.get(self.model_id, {"input": 3.00, "output": 15.00})

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> float:
        """Estimate USD cost from token counts."""
        p = self.pricing
        return (input_tokens / 1_000_000) * p["input"] + \
               (output_tokens / 1_000_000) * p["output"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "provider": self.provider,
            "label": self.label,
            "pricing_input_per_1m": self.pricing["input"],
            "pricing_output_per_1m": self.pricing["output"],
        }


# Predefined model sets for cross-model comparison
# Each set is a group of models that can be compared together.
# API keys must be set via environment variables (see llm_direct.py).
PRESET_MODELS: dict[str, list[ModelConfig]] = {
    "default": [
        ModelConfig(model_id="deepseek-v4-flash", provider="deepseek",
                    label="DeepSeek V4 Flash",
                    api_key_env="DEEPSEEK_API_KEY"),
        ModelConfig(model_id="Pro/moonshotai/Kimi-K2.6", provider="kimi",
                    label="Kimi K2.6",
                    api_key_env="SILICONFLOW_API_KEY"),
        ModelConfig(model_id="Pro/zai-org/GLM-5.1", provider="glm",
                    label="GLM 5.1",
                    api_key_env="SILICONFLOW_API_KEY"),
    ],
    "claude": [
        ModelConfig(model_id="claude-sonnet-5", provider="anthropic",
                    label="Claude Sonnet 5",
                    api_key_env="ANTHROPIC_API_KEY"),
        ModelConfig(model_id="claude-haiku-4-5", provider="anthropic",
                    label="Claude Haiku 4.5",
                    api_key_env="ANTHROPIC_API_KEY"),
    ],
    "openai": [
        ModelConfig(model_id="gpt-4o", provider="openai",
                    label="GPT-4o",
                    api_key_env="OPENAI_API_KEY"),
        ModelConfig(model_id="gpt-4o-mini", provider="openai",
                    label="GPT-4o Mini",
                    api_key_env="OPENAI_API_KEY"),
    ],
    "budget": [
        ModelConfig(model_id="deepseek-v3", provider="deepseek",
                    label="DeepSeek V3",
                    api_key_env="DEEPSEEK_API_KEY"),
        # Qwen via SiliconFlow (硅基流动)
        ModelConfig(model_id="Qwen/Qwen3.5-27B", provider="qwen",
                    label="Qwen Turbo",
                    api_key_env="QWEN_API_KEY"),
        # Kimi via SiliconFlow (硅基流动)
        ModelConfig(model_id="moonshotai/Kimi-K2.7-Code", provider="kimi",
                    label="Kimi K2.5",
                    api_key_env="KIMI_API_KEY"),
    ],
    "full": [
        ModelConfig(model_id="deepseek-v4-pro", provider="deepseek",
                    label="DeepSeek V4 Pro",
                    api_key_env="DEEPSEEK_API_KEY"),
        ModelConfig(model_id="deepseek-v4-flash", provider="deepseek",
                    label="DeepSeek V4 Flash",
                    api_key_env="DEEPSEEK_API_KEY"),
        # Kimi / GLM / Qwen via SiliconFlow (硅基流动)
        ModelConfig(model_id="Pro/moonshotai/Kimi-K2.6", provider="kimi",
                    label="Kimi K2.6",
                    api_key_env="KIMI_API_KEY"),
        ModelConfig(model_id="Pro/zai-org/GLM-5.1", provider="glm",
                    label="GLM 5.1",
                    api_key_env="GLM_API_KEY"),
        ModelConfig(model_id="Qwen/Qwen3.5-122B-A10B", provider="qwen",
                    label="Qwen Max",
                    api_key_env="QWEN_API_KEY"),
    ],
}


# ---------------------------------------------------------------------------
# Per-model aggregated metrics
# ---------------------------------------------------------------------------

@dataclass
class ModelRunMetrics:
    """Metrics for a single model's run across all evaluated contracts."""

    model: ModelConfig
    total_contracts: int = 0
    succeeded: int = 0
    failed: int = 0
    timeout: int = 0

    # Detection
    tp: int = 0; fp: int = 0; tn: int = 0; fn: int = 0
    recall: float = 0.0
    precision: float = 0.0
    f1_score: float = 0.0

    # Latency (seconds)
    latency_avg: float = 0.0
    latency_p50: float = 0.0
    latency_p95: float = 0.0
    latency_p99: float = 0.0
    latency_min: float = 0.0
    latency_max: float = 0.0

    # Cost
    estimated_input_tokens: int = 0
    estimated_output_tokens: int = 0
    estimated_cost_usd: float = 0.0
    avg_cost_per_contract: float = 0.0

    # By severity breakdown
    by_severity: dict[str, dict[str, float]] = field(default_factory=dict)
    by_vuln_type: dict[str, dict[str, float]] = field(default_factory=dict)

    # Sandbox stats
    sandbox_ran: int = 0
    sandbox_passed: int = 0
    sandbox_success_rate: float = 0.0
    sandbox_executed: int = 0         # sandbox actually ran
    sandbox_skipped_by_system: int = 0  # poc_not_applicable
    sandbox_poc_unavailable: int = 0
    sandbox_quick_mode: int = 0

    # New metrics
    total_findings_reported: int = 0
    poc_exec_success_rate: float = 0.0
    failure_scenarios: list[dict] = field(default_factory=list)
    # LLM Judge metrics
    llm_judge_match_rate: float = 0.0
    llm_judge_matches: int = 0
    llm_judge_total: int = 0

    def compute(self) -> None:
        tp_fp = self.tp + self.fp
        tp_fn = self.tp + self.fn
        self.recall = self.tp / tp_fn if tp_fn > 0 else 0.0
        self.precision = self.tp / tp_fp if tp_fp > 0 else 0.0
        self.f1_score = (
            2 * self.precision * self.recall / (self.precision + self.recall)
            if (self.precision + self.recall) > 0 else 0.0
        )
        # Sandbox success rate — only for findings where sandbox actually ran
        self.sandbox_ran = self.sandbox_executed
        if self.sandbox_executed > 0:
            self.sandbox_success_rate = self.sandbox_passed / self.sandbox_executed
            self.poc_exec_success_rate = self.sandbox_success_rate
        if self.succeeded > 0:
            self.avg_cost_per_contract = self.estimated_cost_usd / self.succeeded

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model.to_dict(),
            "total_contracts": self.total_contracts,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "timeout": self.timeout,
            "success_rate": round(self.succeeded / max(1, self.total_contracts), 4),
            "detection": {
                "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn,
                "recall": round(self.recall, 4),
                "precision": round(self.precision, 4),
                "f1_score": round(self.f1_score, 4),
                "total_findings_reported": self.total_findings_reported,
                "llm_judge_match_rate": round(self.llm_judge_match_rate, 4),
                "llm_judge_matches": self.llm_judge_matches,
                "llm_judge_total": self.llm_judge_total,
            },
            "latency": {
                "avg_s": round(self.latency_avg, 1),
                "p50_s": round(self.latency_p50, 1),
                "p95_s": round(self.latency_p95, 1),
                "p99_s": round(self.latency_p99, 1),
                "min_s": round(self.latency_min, 1),
                "max_s": round(self.latency_max, 1),
            },
            "cost": {
                "estimated_input_tokens": self.estimated_input_tokens,
                "estimated_output_tokens": self.estimated_output_tokens,
                "estimated_cost_usd": round(self.estimated_cost_usd, 4),
                "avg_cost_per_contract_usd": round(self.avg_cost_per_contract, 4),
            },
            "sandbox": {
                "executed": self.sandbox_executed,
                "passed": self.sandbox_passed,
                "success_rate": round(self.sandbox_success_rate, 4),
                "poC_exec_success_rate": round(self.poc_exec_success_rate, 4),
                "skipped_by_system": self.sandbox_skipped_by_system,
                "poc_unavailable": self.sandbox_poc_unavailable,
                "quick_mode": self.sandbox_quick_mode,
            },
            "failure_scenarios": self.failure_scenarios,
            "by_severity": {
                sev: {k: round(v, 4) for k, v in m.items()}
                for sev, m in self.by_severity.items()
            },
            "by_vuln_type": {
                vt: {k: round(v, 4) for k, v in m.items()}
                for vt, m in self.by_vuln_type.items()
            },
        }


# ---------------------------------------------------------------------------
# Cross-model evaluator
# ---------------------------------------------------------------------------

@dataclass
class CrossModelResult:
    """Complete cross-model evaluation results."""

    models: list[ModelConfig]
    runs: dict[str, ModelRunMetrics] = field(default_factory=dict)  # model_id → metrics
    contracts_tested: int = 0
    total_elapsed_s: float = 0.0

    # Scoring per dimension (for radar / comparison table)
    dimension_scores: dict[str, dict[str, float]] = field(default_factory=dict)
    # model_id → {detection, success, latency, cost}

    def compute_dimension_scores(self) -> None:
        """Normalise each dimension to 0-1 for cross-model comparison."""
        model_ids = [m.model_id for m in self.models]

        # Detection: use F1
        detection_raw = {
            mid: self.runs[mid].f1_score
            for mid in model_ids if mid in self.runs
        }
        max_det = max(detection_raw.values()) if detection_raw else 1.0
        self.dimension_scores.setdefault("detection", {}).update({
            mid: (v / max_det) if max_det > 0 else 0.0
            for mid, v in detection_raw.items()
        })

        # Success rate
        success_raw = {
            mid: self.runs[mid].succeeded / max(1, self.runs[mid].total_contracts)
            for mid in model_ids if mid in self.runs
        }
        max_succ = max(success_raw.values()) if success_raw else 1.0
        self.dimension_scores.setdefault("success", {}).update({
            mid: (v / max_succ) if max_succ > 0 else 0.0
            for mid, v in success_raw.items()
        })

        # Latency: lower is better, normalize inversely
        latency_raw = {
            mid: self.runs[mid].latency_p95
            for mid in model_ids if mid in self.runs
        }
        max_lat = max(latency_raw.values()) if latency_raw else 1.0
        self.dimension_scores.setdefault("latency", {}).update({
            mid: 1.0 - (v / (max_lat * 1.2)) if max_lat > 0 else 0.0
            for mid, v in latency_raw.items()
        })

        # Token efficiency: lower total tokens is better — normalize inversely
        token_raw = {
            mid: self.runs[mid].estimated_input_tokens + self.runs[mid].estimated_output_tokens
            for mid in model_ids if mid in self.runs
        }
        max_token = max(token_raw.values()) if token_raw else 1.0
        self.dimension_scores.setdefault("cost", {}).update({
            mid: 1.0 - (v / (max_token * 1.2)) if max_token > 0 else 0.0
            for mid, v in token_raw.items()
        })

    def to_dict(self) -> dict[str, Any]:
        return {
            "models": [m.to_dict() for m in self.models],
            "contracts_tested": self.contracts_tested,
            "total_elapsed_s": round(self.total_elapsed_s, 0),
            "runs": {mid: run.to_dict() for mid, run in self.runs.items()},
            "dimension_scores": {
                dim: {mid: round(s, 4) for mid, s in scores.items()}
                for dim, scores in self.dimension_scores.items()
            },
        }

    def winner(self, dimension: str) -> str | None:
        """Return the model_id with the highest score in a dimension."""
        scores = self.dimension_scores.get(dimension, {})
        if not scores:
            return None
        return max(scores, key=scores.get)  # type: ignore[arg-type]


def _percentile(sorted_values: list[float], p: float) -> float:
    if not sorted_values:
        return 0.0
    k = (len(sorted_values) - 1) * p / 100
    f = int(k)
    c = k - f
    if f + 1 < len(sorted_values):
        return sorted_values[f] + c * (sorted_values[f + 1] - sorted_values[f])
    return sorted_values[f]


def _estimate_tokens(text: str) -> int:
    """Quick token estimate: ~4 chars per token for English / code."""
    return max(1, math.ceil(len(text) / 4))


class CrossModelEvaluator:
    """Orchestrates evaluation across multiple model configurations."""

    def __init__(self, models: list[ModelConfig], mode: str = "quick") -> None:
        self.models = models
        self.mode = mode
        self._runners: dict[str, Any] = {}  # lazy init per model

    def evaluate(
        self,
        contracts: list[ContractGroundTruth],
        max_contracts: int = 0,
        concurrency: int = 2,
        on_model_progress: callable | None = None,
        use_llm_judge: bool = False,
    ) -> CrossModelResult:
        """Run evaluation across all models. Returns aggregated comparison.

        When ``use_llm_judge`` is True, LLM Judge semantically matches each
        audit report against ground truth vulnerability types, replacing the
        coarse findings_count heuristic with fine-grained type-level matching.
        """
        if max_contracts > 0:
            contracts = contracts[:max_contracts]

        result = CrossModelResult(
            models=list(self.models),
            contracts_tested=len(contracts),
        )
        t0 = time.perf_counter()

        from .detection import evaluate_contract

        gt_map = {c.contract_id: c for c in contracts}

        # ── LLM Judge (optional) ─────────────────────────────────────
        llm_judge_results: dict[str, dict[str, Any]] = {}
        LLMJudge = None  # type: ignore[assignment]
        LLMJudgeResult = None  # type: ignore[assignment]
        if use_llm_judge:
            try:
                from eval.pipeline.llm_judge import LLMJudge as _LLMJudge  # type: ignore[import-not-found,no-redef]
                from eval.pipeline.schemas import LLMJudgeResult as _LLMJudgeResult  # type: ignore[import-not-found,no-redef]
                LLMJudge = _LLMJudge
                LLMJudgeResult = _LLMJudgeResult

                judge = LLMJudge(use_fallback=True, model="deepseek-v4-pro")
                print("\n  [*] LLM Judge enabled for cross-model evaluation")
            except ImportError:
                print("\n  [WARN] LLM judge not available, falling back to heuristic")
                use_llm_judge = False

        for model_cfg in self.models:
            print(f"\n{'=' * 60}")
            print(f"  Model: {model_cfg.label} ({model_cfg.model_id})")
            print(f"  Provider: {model_cfg.provider}")
            print(f"{'=' * 60}")

            model_metrics = ModelRunMetrics(model=model_cfg)
            model_metrics.total_contracts = len(contracts)

            # Run audits for this model
            model_results = self._run_model_audits(
                model_cfg, contracts, concurrency, mode=self.mode
            )

            latencies: list[float] = []
            total_in = 0
            total_out = 0
            failure_categories: dict[str, int] = {}

            # ── Run LLM judge for this model (if enabled) ────────────
            model_llm_judge: dict[str, Any] = {}
            if use_llm_judge and LLMJudge is not None:
                print(f"\n  LLM Judge: evaluating {model_cfg.label} audit reports...")
                for i, ar in enumerate(model_results):
                    gt = gt_map.get(ar.contract_id)
                    if ar.success and gt:
                        gt_types = gt.vulnerability_types() if hasattr(gt, 'vulnerability_types') else []
                        gt_type = gt_types[0] if gt_types else "None"
                        jr = judge.judge_audit_report(
                            final_report=ar.final_report,
                            ground_truth_type=gt_type,
                            contract_code=gt.source_code if hasattr(gt, 'source_code') else "",
                            raw_response=ar.raw_response,
                            case_id=i,
                        )
                    else:
                        gt_types = gt.vulnerability_types() if gt and hasattr(gt, 'vulnerability_types') else []
                        gt_type = gt_types[0] if gt_types else "None"
                        jr = LLMJudgeResult(
                            case_id=i, judge_model="",
                            detected_type="", ground_truth_type=gt_type,
                            match=False, verdict="no_match", confidence=0.9,
                            reasoning=f"Audit status: {ar.status}" + (f", error: {ar.error[:100]}" if ar.error else ""),
                        )
                    model_llm_judge[ar.contract_id] = jr
                match_count = sum(1 for r in model_llm_judge.values() if getattr(r, 'match', False))
                print(f"    Match: {match_count}/{len(model_llm_judge)}")

            for ar in model_results:
                # Track success/failure
                if ar.status == "succeeded":
                    model_metrics.succeeded += 1
                elif ar.status == "timeout":
                    model_metrics.timeout += 1
                else:
                    model_metrics.failed += 1

                if ar.latency_s > 0:
                    latencies.append(ar.latency_s)

                # Token counting — use estimate from AuditResult
                tok = ar.token_usage
                total_in += tok.get("input", 0)
                total_out += tok.get("output", 0)

                # Sandbox classification
                cat = ar.sandbox_category
                if cat == "executed":
                    model_metrics.sandbox_executed += 1
                    if ar.sandbox_passed:
                        model_metrics.sandbox_passed += 1
                elif cat == "skipped_by_system":
                    model_metrics.sandbox_skipped_by_system += 1
                elif cat == "poc_unavailable":
                    model_metrics.sandbox_poc_unavailable += 1
                elif cat == "quick_mode":
                    model_metrics.sandbox_quick_mode += 1

                # Vulnerability-type-level detection matching (via LLM Judge)
                gt = gt_map.get(ar.contract_id)
                if gt:
                    llm_jr = model_llm_judge.get(ar.contract_id) if model_llm_judge else None
                    ev = evaluate_contract(ar, gt, llm_judge=llm_jr)
                    model_metrics.tp += ev["tp"]
                    model_metrics.fp += ev["fp"]
                    model_metrics.tn += ev["tn"]
                    model_metrics.fn += ev["fn"]
                    model_metrics.total_findings_reported += ev["findings_reported"]

                # Failure scenarios
                err = ar.sandbox_error_type
                if err and err not in ("", "quick_mode_skipped_docker", "poc_not_applicable"):
                    failure_categories[err] = failure_categories.get(err, 0) + 1

            # ── LLM Judge aggregation for this model ──────────────────
            if model_llm_judge:
                model_metrics.llm_judge_total = len(model_llm_judge)
                model_metrics.llm_judge_matches = sum(
                    1 for r in model_llm_judge.values() if getattr(r, 'match', False)
                )
                model_metrics.llm_judge_match_rate = (
                    model_metrics.llm_judge_matches / max(1, model_metrics.llm_judge_total)
                )

            # Compute latencies
            if latencies:
                sorted_lat = sorted(latencies)
                model_metrics.latency_avg = sum(sorted_lat) / len(sorted_lat)
                model_metrics.latency_p50 = _percentile(sorted_lat, 50)
                model_metrics.latency_p95 = _percentile(sorted_lat, 95)
                model_metrics.latency_p99 = _percentile(sorted_lat, 99)
                model_metrics.latency_min = min(sorted_lat)
                model_metrics.latency_max = max(sorted_lat)

            # Cost estimation
            model_metrics.estimated_input_tokens = total_in
            model_metrics.estimated_output_tokens = total_out
            model_metrics.estimated_cost_usd = model_cfg.estimate_cost(total_in, total_out)

            # Build failure scenarios
            category_labels = {
                "compile_error": ("PoC 编译失败", "LLM 生成的 PoC 代码 Foundry 编译不通过"),
                "test_fail": ("PoC 运行失败", "PoC 编译通过但断言未通过"),
                "infra_error": ("沙箱基础设施故障", "Docker/Foundry 环境问题"),
                "poc_unavailable": ("PoC 未生成", "LLM 未能生成有效 PoC 代码"),
            }
            for cat, count in sorted(failure_categories.items()):
                label, desc = category_labels.get(cat, (cat, ""))
                model_metrics.failure_scenarios.append({
                    "type": cat, "name": label, "description": desc, "count": count,
                })

            model_metrics.compute()
            result.runs[model_cfg.model_id] = model_metrics

            if on_model_progress:
                on_model_progress(model_cfg, model_metrics)

        result.total_elapsed_s = time.perf_counter() - t0
        result.compute_dimension_scores()
        return result

    def _run_model_audits(
        self,
        model_cfg: ModelConfig,
        contracts: list[ContractGroundTruth],
        concurrency: int,
        mode: str = "quick",
    ) -> list[Any]:
        """Run audits for a single model.

        所有跨模型对比统一走 AutoAudit 后端 API，确保每个模型经过相同的审计管线
        (KG 知识图谱 → RAG 检索 → LLM 审计 → 报告生成 → Debate Room 辩论验证)，
        仅在沙箱执行上有区别：
          - deep 模式:  完整 Docker Foundry 沙箱 + 自愈循环
          - quick 模式: 跳过 Docker 沙箱，仅 LLM + RAG + Debate

        model_id 传递给后端以切换目标 LLM，保证对比的公平性。
        """
        sandbox = "Docker 沙箱" if mode == "deep" else "无沙箱 (LLM+RAG+Debate)"
        print(f"  Using AutoAudit API ({mode} mode, {sandbox}, model={model_cfg.model_id})")

        from eval.runner.audit_runner import AuditRunner
        runner = AuditRunner(mode=mode, model_id=model_cfg.model_id)
        if concurrency > 1:
            return runner.audit_batch_async(contracts, max_concurrency=concurrency)
        return runner.audit_batch(contracts)
