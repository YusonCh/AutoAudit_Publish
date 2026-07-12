"""
eval/pipeline/step_runner.py — Main orchestrator for step-by-step evaluation.

Runs the full pipeline on all test cases, aggregates metrics, and saves
per-case JSON outputs. Supports single-model and cross-model evaluation.

Usage:
    from eval.pipeline.step_runner import StepRunner
    runner = StepRunner(model="deepseek-v4-pro", mode="quick")
    metrics = runner.run_all("rag/test_cases.json", output_dir="eval/output/step_results/")
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# Auto-load .env so env vars are available when used as a library
try:
    from dotenv import load_dotenv
    _env_path = Path(__file__).resolve().parent.parent / ".env"
    if _env_path.exists():
        load_dotenv(_env_path)
except ImportError:
    pass

from .schemas import (
    StageOutput,
    PerCaseResult,
    AggregateMetrics,
    PIPELINE_STAGES,
    STAGE_LABELS,
)
from .step_evaluator import StepEvaluator


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class StepRunner:
    """Runs step-by-step evaluation across all test cases.

    Parameters
    ----------
    model : str
        Default model ID for audit.
    mode : str
        "quick" (no sandbox) or "deep" (with Docker sandbox).
    api_key : str | None
        API key for LLM provider.
    base_url : str | None
        Base URL for the API.
    skip_stages : set[str] | None
        Stage names to skip globally.
    top_k : int
        RAG retrieval top_k.
    output_dir : str | Path
        Directory to save per-case JSON outputs.
    """

    def __init__(
        self,
        model: str = "deepseek-v4-pro",
        mode: str = "quick",
        api_key: str | None = None,
        base_url: str | None = None,
        skip_stages: set[str] | None = None,
        top_k: int = 5,
        output_dir: str | Path = "",
    ) -> None:
        self.model = model
        self.mode = mode
        self.api_key = api_key
        self.base_url = base_url
        self.skip_stages = skip_stages or set()
        self.top_k = top_k
        self.output_dir = Path(output_dir) if output_dir else (_PROJECT_ROOT / "eval" / "output" / "step_results")
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run_all(
        self,
        test_cases_path: str | Path = "",
        limit: int = 0,
        save_per_case: bool = True,
    ) -> tuple[list[PerCaseResult], AggregateMetrics]:
        """Run step evaluation on all test cases.

        Args:
            test_cases_path: Path to JSON file with test cases (default: rag/test_cases.json)
            limit: Max cases to run (0 = all)
            save_per_case: Whether to save per-case JSON files

        Returns:
            (list of PerCaseResult, AggregateMetrics)
        """
        # Load test cases
        if not test_cases_path:
            test_cases_path = str(_PROJECT_ROOT / "rag" / "test_cases.json")
        cases = self._load_test_cases(str(test_cases_path))
        if limit > 0:
            cases = cases[:limit]

        print(f"\n{'=' * 72}")
        print(f"  Step-by-Step Evaluation")
        print(f"  Model: {self.model} | Mode: {self.mode}")
        print(f"  Cases: {len(cases)} | Top-K: {self.top_k}")
        print(f"  Output: {self.output_dir}")
        print(f"{'=' * 72}")

        # Create evaluator
        evaluator = StepEvaluator(
            model=self.model,
            api_key=self.api_key,
            base_url=self.base_url,
            mode=self.mode,
            skip_stages=self.skip_stages,
            top_k=self.top_k,
        )

        # Warm up RAG (ChromaDB + embeddings) to avoid cold-start latency
        # on the first case (which can take 15s vs 0.1s for subsequent cases).
        if "stage2" not in self.skip_stages:
            print(f"\n  Warming up RAG...")
            try:
                from rag.code_parser import extract_patterns
                from rag.hybrid_search import search
                warmup_code = "pragma solidity ^0.8.0; contract Warmup { function foo() external {} }"
                warmup_patterns = extract_patterns(warmup_code)
                search(warmup_code, code_patterns=warmup_patterns, top_k=1)
                print(f"  RAG warmup complete.")
            except Exception as e:
                print(f"  RAG warmup skipped: {e}")

        # Run all cases
        t_start = time.perf_counter()
        results: list[PerCaseResult] = []
        for i, case in enumerate(cases):
            result = evaluator.evaluate_case(case, case_index=i + 1)
            results.append(result)

            if save_per_case:
                self._save_case_result(result)

        total_duration = time.perf_counter() - t_start

        # Compute aggregate metrics
        metrics = self._compute_aggregate(results, total_duration)
        self._save_aggregate(metrics, results)

        # Print summary
        self._print_summary(metrics)

        return results, metrics

    def run_cross_model(
        self,
        models: list[str],
        test_cases_path: str = "",
        limit: int = 0,
    ) -> dict[str, Any]:
        """Run step evaluation with multiple models for comparison.

        Args:
            models: List of model IDs to compare
            test_cases_path: Path to test cases JSON
            limit: Max cases per model

        Returns:
            Cross-model comparison dict
        """
        all_metrics: dict[str, AggregateMetrics] = {}
        all_results: dict[str, list[PerCaseResult]] = {}

        for model_id in models:
            print(f"\n{'=' * 60}")
            print(f"  Cross-Model: {model_id}")
            print(f"{'=' * 60}")

            model_output = self.output_dir / f"model_{model_id.replace('/', '_')}"
            model_output.mkdir(parents=True, exist_ok=True)

            runner = StepRunner(
                model=model_id,
                mode=self.mode,
                api_key=self.api_key,
                base_url=self.base_url,
                skip_stages=self.skip_stages,
                top_k=self.top_k,
                output_dir=model_output,
            )
            results, metrics = runner.run_all(
                test_cases_path=test_cases_path,
                limit=limit,
                save_per_case=True,
            )
            all_metrics[model_id] = metrics
            all_results[model_id] = results

        # Build cross-model comparison
        comparison = self._build_cross_model_comparison(all_metrics, all_results)
        cross_path = self.output_dir / f"cross_model_comparison_{_now_iso().replace(':', '-')}.json"
        with open(cross_path, "w", encoding="utf-8") as f:
            json.dump(comparison, f, ensure_ascii=False, indent=2)
        print(f"\n  Cross-model comparison saved to: {cross_path}")

        return comparison

    # ------------------------------------------------------------------
    # Aggregation
    # ------------------------------------------------------------------

    def _compute_aggregate(
        self, results: list[PerCaseResult], total_duration: float
    ) -> AggregateMetrics:
        """Compute aggregate metrics from all per-case results."""
        m = AggregateMetrics()
        m.total_cases = len(results)
        m.total_duration_s = total_duration
        m.avg_per_case_s = total_duration / max(1, len(results))

        # Count errors
        m.cases_with_errors = sum(1 for r in results if r.errors)

        # --- Stage success rates ---
        stage_counts: dict[str, dict[str, int]] = {}
        stage_durations: dict[str, list[float]] = {}
        for stage_name in PIPELINE_STAGES:
            stage_counts[stage_name] = {"total": 0, "success": 0, "error": 0, "skipped": 0}
            stage_durations[stage_name] = []

        for r in results:
            for stage_name, stage in r.stages.items():
                if stage_name not in stage_counts:
                    continue
                stage_counts[stage_name]["total"] += 1
                stage_counts[stage_name][stage.status] += 1
                if stage.duration_s > 0:
                    stage_durations[stage_name].append(stage.duration_s)

        for stage_name in PIPELINE_STAGES:
            counts = stage_counts.get(stage_name, {"total": 0, "success": 0, "error": 0, "skipped": 0})
            total = counts["total"]
            durs = stage_durations.get(stage_name, [])
            m.stage_success_rates[stage_name] = {
                "label": STAGE_LABELS.get(stage_name, stage_name),
                "total": total,
                "success": counts["success"],
                "error": counts["error"],
                "skipped": counts["skipped"],
                "success_rate": counts["success"] / max(1, total),
                "avg_duration_s": round(statistics.mean(durs), 3) if durs else 0.0,
            }

        # --- LLM Judge statistics ---
        judge_verdicts: dict[str, int] = {"exact_match": 0, "semantic_match": 0, "partial_match": 0, "no_match": 0}
        judge_confidences: list[float] = []
        by_vuln_type: dict[str, dict[str, Any]] = {}
        judge_used = 0

        for r in results:
            gt_type = r.ground_truth.vuln_type
            if gt_type not in by_vuln_type:
                by_vuln_type[gt_type] = {"count": 0, "match_count": 0, "confidences": []}

            by_vuln_type[gt_type]["count"] += 1

            if r.llm_judge:
                judge_used += 1
                judge_verdicts[r.llm_judge.verdict] = judge_verdicts.get(r.llm_judge.verdict, 0) + 1
                judge_confidences.append(r.llm_judge.confidence)
                if r.llm_judge.match:
                    by_vuln_type[gt_type]["match_count"] += 1
                by_vuln_type[gt_type]["confidences"].append(r.llm_judge.confidence)

        match_count = judge_verdicts["exact_match"] + judge_verdicts["semantic_match"] + judge_verdicts["partial_match"]
        strict_match = judge_verdicts["exact_match"] + judge_verdicts["semantic_match"]

        # Compute per-type rates
        for vt, data in by_vuln_type.items():
            data["match_rate"] = data["match_count"] / max(1, data["count"])
            data["avg_confidence"] = round(statistics.mean(data["confidences"]), 3) if data["confidences"] else 0.0
            del data["confidences"]  # clean up

        m.judge_stats = {
            "total_judged": judge_used,
            "exact_match": judge_verdicts["exact_match"],
            "semantic_match": judge_verdicts["semantic_match"],
            "partial_match": judge_verdicts["partial_match"],
            "no_match": judge_verdicts["no_match"],
            "match_rate": round(match_count / max(1, judge_used), 4),
            "strict_match_rate": round(strict_match / max(1, judge_used), 4),
            "avg_confidence": round(statistics.mean(judge_confidences), 4) if judge_confidences else 0.0,
            "by_vuln_type": by_vuln_type,
        }

        # --- Sandbox statistics ---
        sb = {"total_attempted": 0, "poc_generated": 0, "compile_success": 0, "test_passed": 0,
              "by_error_type": {}}
        for r in results:
            sb_stage = r.stages.get("stage5_sandbox")
            if sb_stage is None or sb_stage.status == "skipped":
                continue
            sb["total_attempted"] += 1
            d = sb_stage.data
            if d.get("poc_generated"):
                sb["poc_generated"] += 1
            if d.get("compile_success"):
                sb["compile_success"] += 1
            if d.get("test_passed"):
                sb["test_passed"] += 1
            et = sb_stage.error_type or "unknown"
            if sb_stage.status == "error" or not d.get("test_passed"):
                sb["by_error_type"][et] = sb["by_error_type"].get(et, 0) + 1

        sb["compile_rate"] = sb["compile_success"] / max(1, sb["poc_generated"])
        sb["runtime_rate"] = sb["test_passed"] / max(1, sb["compile_success"]) if sb["compile_success"] > 0 else 0.0
        m.sandbox_stats = sb

        # --- 8 Core metrics ---
        false_positives = sum(1 for r in results if r.ground_truth.is_safe and r.overall_match is False
                             and any(s.status == "success" and s.data.get("top_detected_type", "")
                                    for s in r.stages.values()))
        false_negatives = sum(1 for r in results if not r.ground_truth.is_safe and not r.overall_match)

        # Simpler: use LLM judge results
        fp_count = 0
        fn_count = 0
        for r in results:
            if r.llm_judge:
                if r.ground_truth.is_safe and r.llm_judge.match:
                    fp_count += 1  # Safe contract flagged as vulnerable
                elif not r.ground_truth.is_safe and not r.llm_judge.match:
                    fn_count += 1  # Vulnerable contract not detected

        detected_count = sum(1 for r in results
                           if any(s.status == "success" and s.data.get("top_detected_type", "")
                                 for s in r.stages.values() if s.stage in ("stage2_rag", "stage3_llm_classifier")))

        m.core_metrics = {
            "total_contracts": m.total_cases,
            "detected_vulns_count": detected_count,
            "poc_exec_success_rate": round(sb["test_passed"] / max(1, sb["total_attempted"]), 4),
            "false_positives": fp_count,
            "false_negatives": fn_count,
            "sandbox_env_success_rate": round(sb["runtime_rate"], 4),
            "avg_execution_time_s": round(m.avg_per_case_s, 1),
            "failure_scenarios": [
                {"type": et, "count": c} for et, c in sb["by_error_type"].items()
            ],
        }

        # --- Limitations ---
        m.limitations = self._collect_limitations(results)
        m.by_vuln_type = by_vuln_type

        return m

    def _collect_limitations(self, results: list[PerCaseResult]) -> dict[str, Any]:
        """Collect system limitation data."""
        lim: dict[str, list[dict]] = {
            "rag_blind_spots": [],
            "poc_compile_failures": [],
            "sandbox_timeouts": [],
            "false_positives_list": [],
            "missed_vulnerabilities": [],
            "needs_manual_review": [],
        }

        for r in results:
            # RAG blind spots: RAG retrieved nothing or low confidence
            rag = r.stages.get("stage2_rag")
            if rag and rag.status == "success":
                conf = rag.data.get("top_confidence", 1.0)
                if conf < 0.3:
                    lim["rag_blind_spots"].append({
                        "case_id": r.case_id, "name": r.name,
                        "gt": r.ground_truth.vuln_type,
                        "rag_confidence": conf,
                    })

            # PoC compile failures
            sb = r.stages.get("stage5_sandbox")
            if sb and sb.status == "error" and sb.error_type == "compile_error":
                lim["poc_compile_failures"].append({
                    "case_id": r.case_id, "name": r.name, "error": sb.error,
                })

            # Sandbox timeouts
            if sb and sb.error_type == "timeout":
                lim["sandbox_timeouts"].append({
                    "case_id": r.case_id, "name": r.name,
                })

            # False positives
            if r.llm_judge and r.ground_truth.is_safe and r.llm_judge.match:
                lim["false_positives_list"].append({
                    "case_id": r.case_id, "name": r.name,
                    "detected": r.llm_judge.detected_type,
                    "gt": r.ground_truth.vuln_type,
                })

            # Missed vulnerabilities (FN)
            if r.llm_judge and not r.ground_truth.is_safe and not r.llm_judge.match:
                lim["missed_vulnerabilities"].append({
                    "case_id": r.case_id, "name": r.name,
                    "detected": r.llm_judge.detected_type,
                    "gt": r.ground_truth.vuln_type,
                })

            # Needs manual review (low judge confidence)
            if r.llm_judge and r.llm_judge.confidence < 0.5:
                lim["needs_manual_review"].append({
                    "case_id": r.case_id, "name": r.name,
                    "judge_confidence": r.llm_judge.confidence,
                    "verdict": r.llm_judge.verdict,
                })

        return lim

    # ------------------------------------------------------------------
    # Cross-model comparison
    # ------------------------------------------------------------------

    def _build_cross_model_comparison(
        self,
        all_metrics: dict[str, AggregateMetrics],
        all_results: dict[str, list[PerCaseResult]],
    ) -> dict[str, Any]:
        """Build cross-model comparison from per-model metrics."""
        comparison = {
            "models_compared": list(all_metrics.keys()),
            "generated_at": _now_iso(),
            "dimensions": {},
            "per_model": {},
        }

        for model_id, metrics in all_metrics.items():
            m_data: dict[str, Any] = {
                "model_id": model_id,
                "total_cases": metrics.total_cases,
            }

            # Dimension 1: Detection effectiveness
            js = metrics.judge_stats
            m_data["detection"] = {
                "match_rate": js.get("match_rate", 0),
                "strict_match_rate": js.get("strict_match_rate", 0),
                "exact_match": js.get("exact_match", 0),
                "semantic_match": js.get("semantic_match", 0),
                "partial_match": js.get("partial_match", 0),
                "no_match": js.get("no_match", 0),
                "avg_confidence": js.get("avg_confidence", 0),
            }

            # Dimension 2: Execution success
            m_data["execution"] = {
                "judge_success_rate": js.get("match_rate", 0),
                "sandbox_rate": metrics.sandbox_stats.get("runtime_rate", 0),
                "compile_rate": metrics.sandbox_stats.get("compile_rate", 0),
            }

            # Dimension 3: Latency
            m_data["latency"] = {
                "avg_per_case_s": metrics.avg_per_case_s,
                "total_duration_s": metrics.total_duration_s,
                "stages": {
                    k: v.get("avg_duration_s", 0) for k, v in metrics.stage_success_rates.items()
                },
            }

            # Dimension 4: Cost
            m_data["core_metrics"] = metrics.core_metrics
            m_data["limitations"] = metrics.limitations

            comparison["per_model"][model_id] = m_data

        # Dimension scores (normalized 0-1 for comparison)
        comparison["dimensions"] = self._compute_dimension_scores(comparison["per_model"])

        return comparison

    @staticmethod
    def _compute_dimension_scores(per_model: dict) -> dict[str, dict[str, float]]:
        """Compute normalized dimension scores for cross-model comparison."""
        dims = {"detection": {}, "execution": {}, "latency": {}, "cost": {}}

        for model_id, data in per_model.items():
            dims["detection"][model_id] = data["detection"].get("match_rate", 0)
            dims["execution"][model_id] = data["execution"].get("judge_success_rate", 0)
            dims["latency"][model_id] = 1.0 / max(1, data["latency"].get("avg_per_case_s", 1))
            # Cost: use inverse of total duration as proxy
            dims["cost"][model_id] = 1.0 / max(1, data["latency"].get("total_duration_s", 1))

        return dims

    # ------------------------------------------------------------------
    # I/O
    # ------------------------------------------------------------------

    def _load_test_cases(self, path: str) -> list[dict]:
        """Load test cases from JSON file."""
        with open(path, encoding="utf-8") as f:
            cases = json.load(f)
        if not isinstance(cases, list):
            raise ValueError(f"Expected JSON array, got {type(cases).__name__}")
        return cases

    def _save_case_result(self, result: PerCaseResult) -> None:
        """Save per-case result to JSON file."""
        filename = f"case_{result.case_id:03d}_{result.name}.json"
        filepath = self.output_dir / filename
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, ensure_ascii=False, indent=2)

    def _save_aggregate(
        self, metrics: AggregateMetrics, results: list[PerCaseResult]
    ) -> None:
        """Save aggregate metrics and full results."""
        ts = _now_iso().replace(":", "-")
        agg_path = self.output_dir / f"aggregate_metrics_{ts}.json"
        with open(agg_path, "w", encoding="utf-8") as f:
            json.dump(metrics.to_dict(), f, ensure_ascii=False, indent=2)
        print(f"\n  Aggregate metrics saved to: {agg_path}")

        # Also save full results
        full_path = self.output_dir / f"all_results_{ts}.json"
        with open(full_path, "w", encoding="utf-8") as f:
            json.dump({
                "meta": {
                    "model": self.model,
                    "mode": self.mode,
                    "total_cases": metrics.total_cases,
                    "generated_at": _now_iso(),
                },
                "aggregate_metrics": metrics.to_dict(),
                "per_case_results": [r.to_dict() for r in results],
            }, f, ensure_ascii=False, indent=2)
        print(f"  Full results saved to: {full_path}")

    @staticmethod
    def _print_summary(metrics: AggregateMetrics) -> None:
        """Print evaluation summary to console."""
        js = metrics.judge_stats
        cm = metrics.core_metrics

        print(f"\n{'=' * 72}")
        print(f"  EVALUATION SUMMARY")
        print(f"{'=' * 72}")
        print(f"  Total cases:               {metrics.total_cases}")
        print(f"  Total duration:            {metrics.total_duration_s:.1f}s")
        print(f"  Avg per case:              {metrics.avg_per_case_s:.1f}s")
        print(f"")
        print(f"  -- LLM Judge --")
        print(f"  Exact match:               {js.get('exact_match', 0)}")
        print(f"  Semantic match:            {js.get('semantic_match', 0)}")
        print(f"  Partial match:             {js.get('partial_match', 0)}")
        print(f"  No match:                  {js.get('no_match', 0)}")
        print(f"  Match rate (lenient):      {js.get('match_rate', 0):.1%}")
        print(f"  Match rate (strict):       {js.get('strict_match_rate', 0):.1%}")
        print(f"  Avg confidence:            {js.get('avg_confidence', 0):.3f}")
        print(f"")
        print(f"  -- 8 Core Metrics --")
        print(f"  Total contracts:           {cm.get('total_contracts', 0)}")
        print(f"  Detected vulns:            {cm.get('detected_vulns_count', 0)}")
        print(f"  PoC exec success rate:     {cm.get('poc_exec_success_rate', 0):.1%}")
        print(f"  False positives (FP):      {cm.get('false_positives', 0)}")
        print(f"  False negatives (FN):      {cm.get('false_negatives', 0)}")
        print(f"  Sandbox success rate:      {cm.get('sandbox_env_success_rate', 0):.1%}")
        print(f"  Avg execution time:        {cm.get('avg_execution_time_s', 0):.1f}s")
        print(f"  Failure scenarios:         {len(cm.get('failure_scenarios', []))} types")
        print(f"")
        print(f"  -- Limitations --")
        lim = metrics.limitations
        print(f"  RAG blind spots:           {len(lim.get('rag_blind_spots', []))}")
        print(f"  PoC compile failures:      {len(lim.get('poc_compile_failures', []))}")
        print(f"  Sandbox timeouts:          {len(lim.get('sandbox_timeouts', []))}")
        print(f"  False positives list:      {len(lim.get('false_positives_list', []))}")
        print(f"  Missed vulnerabilities:    {len(lim.get('missed_vulnerabilities', []))}")
        print(f"  Needs manual review:       {len(lim.get('needs_manual_review', []))}")
        print(f"{'=' * 72}")
