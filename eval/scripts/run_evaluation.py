#!/usr/bin/env python3
"""
One-click evaluation entry point — runs the full evaluation pipeline.

Supports:
    - Quick mode (LLM+RAG only) and deep mode (full Docker sandbox)
    - Single-model evaluation
    - Cross-model comparison (multiple LLM backends)
    - Limitations tracking & failure analysis

Usage:
    # Quick evaluation (LLM + RAG only, no Docker, fast)
    python scripts/run_evaluation.py --mode quick --limit 50

    # Deep evaluation (full Docker sandbox, accurate)
    python scripts/run_evaluation.py --mode deep --limit 50

    # Full evaluation with limitations tracking
    python scripts/run_evaluation.py --mode quick --full --track-limitations

    # Cross-model comparison (uses quick mode for speed)
    python scripts/run_evaluation.py --cross-model --limit 30

    # Cross-model with specific models
    python scripts/run_evaluation.py --cross-model \\
        --models claude-sonnet-5,gpt-4o,deepseek-v4-pro --limit 30

    # Evaluate specific vulnerability types only
    python scripts/run_evaluation.py --vuln-type reentrancy --vuln-type access_control

    # Detection only (no fix pipeline)
    python scripts/run_evaluation.py --detect-only --limit 100
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

_EVAL_DIR = Path(__file__).resolve().parent.parent
_PROJECT_ROOT = _EVAL_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# Auto-load .env file (eval/.env) so DEEPSEEK_API_KEY, OPENAI_API_KEY, etc.
# are available without manual sourcing.
try:
    from dotenv import load_dotenv
    _env_path = _EVAL_DIR / ".env"
    if _env_path.exists():
        load_dotenv(_env_path)
except ImportError:
    pass  # python-dotenv not installed — env vars must be set manually

from eval.config import DEFAULT_AUDIT_MODE, OUTPUT_DIR
from eval.dataset.ground_truth import ContractGroundTruth
from eval.dataset.loader import DatasetLoader
from eval.metrics.aggregator import compute_composite
from eval.metrics.detection import compute_detection_metrics
from eval.metrics.fix_quality import compute_fix_metrics
from eval.metrics.performance import compute_performance_metrics
from eval.metrics.cross_model import (
    CrossModelEvaluator,
    CrossModelResult,
    ModelConfig,
    MODEL_PRICING,
    PRESET_MODELS,
)
from eval.metrics.limitations import analyze_limitations, LimitationsReport
from eval.report.generator import (
    generate_json_report,
    generate_markdown_report,
    save_report,
)
from eval.runner.audit_runner import AuditResult, AuditRunner
from eval.runner.fix_runner import FixResult, FixRunner

# Optional LLM judge imports
try:
    from eval.pipeline.llm_judge import LLMJudge  # type: ignore[import-not-found]
    from eval.pipeline.schemas import LLMJudgeResult  # type: ignore[import-not-found]
except ImportError:
    LLMJudge = None  # type: ignore[assignment]
    LLMJudgeResult = None  # type: ignore[assignment]


def _resolve_models(args: argparse.Namespace) -> list[ModelConfig]:
    """Resolve model configurations from CLI args."""
    if args.models:
        # Custom comma-separated model IDs
        ids = [m.strip() for m in args.models.split(",")]
        models = []
        for mid in ids:
            # Try to find in preset
            found = False
            for preset_models in PRESET_MODELS.values():
                for m in preset_models:
                    if m.model_id == mid:
                        models.append(m)
                        found = True
                        break
                if found:
                    break
            if not found:
                # Create ad-hoc config — infer provider from model ID
                mid_lower = mid.lower()
                if "gpt" in mid_lower:
                    provider = "openai"
                elif "deepseek" in mid_lower:
                    provider = "deepseek"
                elif "gemini" in mid_lower:
                    provider = "google"
                elif "kimi" in mid_lower or "moonshot" in mid_lower:
                    provider = "kimi"
                elif "glm" in mid_lower or "zhipu" in mid_lower:
                    provider = "glm"
                elif "qwen" in mid_lower:
                    provider = "qwen"
                elif "siliconflow" in mid_lower:
                    provider = "siliconflow"
                else:
                    provider = "anthropic"
                models.append(ModelConfig(
                    model_id=mid,
                    provider=provider,
                    label=mid,
                ))
        return models

    # Use preset
    preset_name = args.preset or "default"
    return PRESET_MODELS.get(preset_name, PRESET_MODELS["default"])


# ============================================================================
# Main pipeline
# ============================================================================

def run_full_evaluation(
    mode: str = DEFAULT_AUDIT_MODE,
    max_contracts: int = 0,
    vuln_types: list[str] | None = None,
    run_fix: bool = True,
    detect_only: bool = False,
    concurrency: int = 4,
    run_id: str = "",
    track_limitations: bool = False,
    cross_model: bool = False,
    models: list[ModelConfig] | None = None,
    source: str | None = None,
    use_llm_judge: bool = False,
    safe_count: int = 0,
    vuln_count: int = 0,
) -> int:
    """Run the complete evaluation pipeline."""
    print("=" * 72)
    print("AutoAudit Agent Evaluation v2.0")
    print(f"  mode: {mode}")
    print(f"  max_contracts: {max_contracts if max_contracts > 0 else 'unlimited'}")
    print(f"  safe_count: {safe_count}  vuln_count: {vuln_count}")
    print(f"  vuln_types: {vuln_types or 'all'}")
    print(f"  fix_pipeline: {run_fix}")
    print(f"  concurrency: {concurrency}")
    print(f"  track_limitations: {track_limitations}")
    print(f"  cross_model: {cross_model}")
    if cross_model and models:
        print(f"  models: {[m.model_id for m in models]}")
    print("=" * 72)

    # ---- Load dataset ----
    print("\n[1/5] Loading dataset...")
    loader = DatasetLoader()
    stats = loader.stats()
    print(f"  Total contracts available: {stats['total_contracts']}")
    print(f"  Vulnerable: {stats['vulnerable_contracts']}")
    print(f"  Safe: {stats['safe_contracts']}")
    print(f"  By source: {stats['by_source']}")
    print(f"  By vuln type: {dict(sorted(stats['by_vuln_type'].items()))}")

    if vuln_types:
        contracts: list[ContractGroundTruth] = []
        for vt in vuln_types:
            contracts.extend(loader.load_by_vuln_type(vt))
        seen: set[str] = set()
        contracts = [
            c for c in contracts
            if not (c.contract_id in seen or seen.add(c.contract_id))  # type: ignore[func-returns-value]
        ]
        print(f"  Filtered to vuln_types={vuln_types}: {len(contracts)} contracts")
    elif source:
        contracts = loader.load_by_source(source)
        print(f"  Using source '{source}': {len(contracts)} contracts")
    elif safe_count > 0 or vuln_count > 0:
        # Mixed safe + vulnerable sampling
        safe_contracts = loader.load_safe_only(shuffle=True)
        vuln_contracts = loader.load_vulnerable_only(shuffle=True)
        sc = min(safe_count, len(safe_contracts)) if safe_count > 0 else 0
        vc = min(vuln_count, len(vuln_contracts)) if vuln_count > 0 else max_contracts
        contracts = safe_contracts[:sc] + vuln_contracts[:vc]
        # Shuffle to mix safe and vulnerable
        import random as _random
        _random.shuffle(contracts)
        print(f"  Mixed sampling: {len(contracts)} contracts ({sc} safe + {vc} vulnerable)")
    else:
        # Default: random sample from the default data source
        contracts = loader.sample_default()
        print(f"  Using default source (random sample): {len(contracts)} contracts")
        if len(contracts) == 0:
            # Fallback to all sources
            contracts = loader.load_all()
            print(f"  Default source empty, loaded all: {len(contracts)} contracts")

    if safe_count == 0 and vuln_count == 0 and max_contracts > 0:
        contracts = contracts[:max_contracts]
    print(f"  Evaluating: {len(contracts)} contracts\n")

    # ---- Cross-model evaluation path ----
    if cross_model and models:
        return _run_cross_model_evaluation(
            contracts, models, mode, concurrency, run_id, track_limitations,
            use_llm_judge=use_llm_judge,
        )

    # ---- Single-model evaluation path ----
    gt_map = {c.contract_id: c for c in contracts}

    # ---- Run audits ----
    print("[2/5] Running audit evaluations...")
    runner = AuditRunner(mode=mode)
    t0 = time.perf_counter()

    try:
        if concurrency > 1:
            audit_results = runner.audit_batch_async(contracts, max_concurrency=concurrency)
        else:
            audit_results = runner.audit_batch(contracts)
    except Exception as e:
        print(f"\n  [WARN] Audit batch crashed: {e}")
        import traceback
        traceback.print_exc()
        audit_results = []

    audit_elapsed = time.perf_counter() - t0
    ok = sum(1 for r in audit_results if r.success)
    print(f"\n  Audit done: {ok}/{len(audit_results)} succeeded in {audit_elapsed:.0f}s")

    # ── LLM Judge (optional) ─────────────────────────────────────────
    llm_judge_results: dict[str, Any] | None = None
    if use_llm_judge and LLMJudge is not None:
        print("\n[*] Running LLM judge on audit reports...")
        try:
            judge = LLMJudge(use_fallback=True, model="deepseek-v4-pro")
            llm_judge_results = {}
            gt_map_judge = {c.contract_id: c for c in contracts}
            for i, result in enumerate(audit_results):
                gt = gt_map_judge.get(result.contract_id)
                if result.success and gt:
                    # Determine ground truth type
                    gt_types = gt.vulnerability_types() if hasattr(gt, 'vulnerability_types') else []
                    gt_type = gt_types[0] if gt_types else "None"

                    jr = judge.judge_audit_report(
                        final_report=result.final_report,
                        ground_truth_type=gt_type,
                        contract_code=gt.source_code if hasattr(gt, 'source_code') else "",
                        raw_response=result.raw_response,
                        case_id=i,
                    )
                else:
                    # Audit failed or no ground truth — auto no_match
                    gt_types = gt.vulnerability_types() if gt and hasattr(gt, 'vulnerability_types') else []
                    gt_type = gt_types[0] if gt_types else "None"
                    jr = LLMJudgeResult(
                        case_id=i,
                        judge_model="",
                        detected_type="",
                        ground_truth_type=gt_type,
                        match=False,
                        verdict="no_match",
                        confidence=0.9,
                        reasoning=f"审计状态: {result.status}" + (f", 错误: {result.error[:100]}" if result.error else ""),
                    )
                llm_judge_results[result.contract_id] = jr

            # Print summary
            if llm_judge_results:
                match_count = sum(1 for r in llm_judge_results.values() if getattr(r, 'match', False))
                print(f"  LLM Judge done: {match_count}/{len(llm_judge_results)} matched ground truth")
        except Exception as e:
            print(f"  [WARN] LLM judge failed: {e}")
            import traceback
            traceback.print_exc()
            llm_judge_results = None
    elif use_llm_judge and LLMJudge is None:
        print("\n  [WARN] LLM judge not available (import failed), skipping")

    if detect_only:
        _compute_and_save(
            audit_results, [], contracts, mode, run_id,
            track_limitations=track_limitations,
            llm_judge_results=llm_judge_results,
        )
        return 0

    # ---- Run fixes ----
    fix_results: list[FixResult] = []
    vuln_contracts: list[ContractGroundTruth] = []
    if run_fix:
        print("\n[3/5] Running fix evaluations...")
        vuln_contracts = [
            c for c in contracts if c.vulnerabilities and not c.is_safe
        ]
        if max_contracts > 0:
            vuln_contracts = vuln_contracts[:max(1, max_contracts // 2)]

        print(f"  Fixing: {len(vuln_contracts)} vulnerable contracts")
        fix_runner = FixRunner()
        t1 = time.perf_counter()

        try:
            if concurrency > 1:
                fix_results = fix_runner.fix_batch_async(
                    vuln_contracts, max_concurrency=max(1, concurrency // 2)
                )
            else:
                fix_results = fix_runner.fix_batch(vuln_contracts)
        except Exception as e:
            print(f"\n  [WARN] Fix pipeline crashed: {e}")
            import traceback
            traceback.print_exc()

        fix_elapsed = time.perf_counter() - t1
        ok_fix = sum(1 for r in fix_results if r.success)
        print(f"\n  Fix done: {ok_fix}/{len(fix_results)} succeeded in {fix_elapsed:.0f}s")
    else:
        print("\n[3/5] Skipping fix pipeline (--no-fix)")

    # ---- Verify fixes ----
    sandbox_results = {}
    static_results = {}

    if fix_results:
        print("\n[4/5] Verifying fixes...")
        try:
            from eval.runner.static_verifier import StaticVerifier
            sv = StaticVerifier()
            static_inputs = []
            gt_lookup = {c.contract_id: c for c in contracts}
            for fr in fix_results:
                gt = gt_lookup.get(fr.contract_id)
                if gt and fr.has_fix:
                    static_inputs.append((fr.contract_id, gt.source_code, fr.fixed_contract))
            if static_inputs:
                static_list = sv.verify_batch(static_inputs)
                static_results = {s.contract_id: s for s in static_list}
        except Exception as e:
            print(f"  Static verification unavailable: {e}")

        if mode == "deep":
            try:
                from eval.runner.sandbox_verifier import SandboxVerifier
                sbv = SandboxVerifier()
                sb_inputs = []
                for fr in fix_results:
                    gt = gt_lookup.get(fr.contract_id)
                    if gt and fr.has_fix:
                        sb_inputs.append((gt, fr.fixed_contract))
                if sb_inputs:
                    sb_list = sbv.verify_batch(sb_inputs)
                    sandbox_results = {s.contract_id: s for s in sb_list}
            except Exception as e:
                print(f"  Sandbox verification unavailable: {e}")
    else:
        print("\n[4/5] Skipping verification (no fixes to verify)")

    # ---- Compute metrics & generate report ----
    print("\n[5/5] Computing metrics & generating report...")
    try:
        _compute_and_save(
            audit_results, fix_results, contracts, mode, run_id,
            sandbox_results, static_results,
            track_limitations=track_limitations,
            llm_judge_results=llm_judge_results,
        )
    except Exception as e:
        print(f"\n  [WARN] Report generation failed: {e}")
        _save_raw_results(audit_results, fix_results, contracts, run_id,
                         llm_judge_results=llm_judge_results)
        import traceback
        traceback.print_exc()

    return 0


# ============================================================================
# Cross-model evaluation
# ============================================================================

def _run_cross_model_evaluation(
    contracts: list[ContractGroundTruth],
    models: list[ModelConfig],
    mode: str,
    concurrency: int,
    run_id: str,
    track_limitations: bool,
    use_llm_judge: bool = False,
) -> int:
    """Run evaluation across multiple models and produce comparison report.

    Each model is compared across four dimensions:
      1. Vulnerability detection quality (LLM Judge semantic match)
      2. Execution success rate (audit completion, sandbox pass)
      3. Response latency (P50, P95, P99)
      4. Token efficiency (estimated input + output tokens)
    """
    print("\n[2/5] Running cross-model evaluation...")
    print(f"  Models: {[m.label for m in models]}")
    print(f"  Contracts: {len(contracts)}")
    print(f"  LLM Judge: {'enabled' if use_llm_judge else 'disabled'}")

    evaluator = CrossModelEvaluator(models, mode=mode)
    cross_result = evaluator.evaluate(
        contracts,
        concurrency=concurrency,
        use_llm_judge=use_llm_judge,
    )

    # Build per-model detailed results for unified report
    gt_map = {c.contract_id: c for c in contracts}

    # Use the first model's results as the primary metrics
    # (cross_model_data carries all models for the comparison section)
    primary_model = models[0].model_id
    primary_run = cross_result.runs.get(primary_model)
    if not primary_run and cross_result.runs:
        primary_model = next(iter(cross_result.runs))
        primary_run = cross_result.runs[primary_model]

    # Build detection metrics from cross-model data
    detection = _build_detection_from_cross(cross_result, primary_model)
    fix = _empty_fix_metrics()
    perf = _build_perf_from_cross(cross_result, primary_model)
    composite = compute_composite(detection, fix, perf)

    # Limitations analysis (use primary model results)
    limitations: dict[str, Any] | None = None
    if track_limitations:
        print("\n  Analyzing limitations...")
        # We need raw audit results for limitations analysis
        # For cross-model, analyze each model's limitations separately
        limitations = {"summary": {}, "by_category": {}, "missed_vulns_detail": [],
                       "false_alarms_detail": [], "infrastructure_failures": [],
                       "by_vuln_type": {}, "by_model": {}}

    # Generate report
    meta = {
        "mode": mode,
        "total_contracts": len(contracts),
        "audit_total": len(contracts),
        "fix_total": 0,
        "sources": list({c.source for c in contracts}),
        "cross_model": True,
        "models_compared": [m.to_dict() for m in models],
    }

    md = generate_markdown_report(
        composite, detection, perf, meta,
        cross_model_data=cross_result.to_dict(),
    )
    json_data = generate_json_report(
        composite, detection, perf, meta,
        cross_model_data=cross_result.to_dict(),
    )

    md_path, json_path = save_report(md, json_data, run_id or "cross_model")

    print(f"\n{'=' * 72}")
    print(f"  Cross-model evaluation complete")
    print(f"  Contracts tested: {cross_result.contracts_tested}")
    print(f"  Models compared: {len(models)}")
    for mid, run in cross_result.runs.items():
        label = run.model.label
        f1 = run.f1_score
        tokens = run.estimated_input_tokens + run.estimated_output_tokens
        lat = run.latency_p95
        findings = run.total_findings_reported
        sb_rate = run.sandbox_success_rate
        print(f"    {label:25s}  F1={f1:.3f}  Findings={findings}  P95={lat:.0f}s  Tokens={tokens:,}  Sandbox={sb_rate:.0%}")
    print(f"  Report: {md_path}")
    print(f"  Report (JSON): {json_path}")
    print(f"{'=' * 72}")

    return 0


def _build_detection_from_cross(
    cross_result: CrossModelResult, model_id: str
) -> Any:
    """Build DetectionMetrics from cross-model run data."""
    from eval.metrics.detection import DetectionMetrics

    run = cross_result.runs.get(model_id)
    m = DetectionMetrics()
    if run:
        m.total_contracts = run.total_contracts
        m.tp = run.tp
        m.fp = run.fp
        m.tn = run.tn
        m.fn = run.fn
        m.total_findings_reported = run.total_findings_reported
        m.poc_exec_success_rate = run.poc_exec_success_rate
        m.sandbox_executed = run.sandbox_executed
        m.sandbox_passed = run.sandbox_passed
        m.sandbox_skipped_by_system = run.sandbox_skipped_by_system
        m.sandbox_poc_unavailable = run.sandbox_poc_unavailable
        m.sandbox_quick_mode = run.sandbox_quick_mode
        m.failure_scenarios = run.failure_scenarios
        m.compute()
    else:
        m.compute()
    return m


def _build_perf_from_cross(
    cross_result: CrossModelResult, model_id: str
) -> Any:
    """Build PerformanceMetrics from cross-model run data."""
    from eval.metrics.performance import PerformanceMetrics

    run = cross_result.runs.get(model_id)
    m = PerformanceMetrics()
    if run:
        m.audit_total = run.total_contracts
        m.audit_succeeded = run.succeeded
        m.audit_failed = run.failed + run.timeout
        m.audit_latency_avg = run.latency_avg
        m.audit_latency_p50 = run.latency_p50
        m.audit_latency_p95 = run.latency_p95
        m.audit_latency_p99 = run.latency_p99
        m.audit_latency_min = run.latency_min
        m.audit_latency_max = run.latency_max
        m.compute()
    return m


def _empty_fix_metrics() -> Any:
    from eval.metrics.fix_quality import FixQualityMetrics
    m = FixQualityMetrics()
    m.compute()
    return m


# ============================================================================
# Report generation helpers
# ============================================================================

def _save_raw_results(
    audit_results: list[AuditResult],
    fix_results: list[FixResult],
    contracts: list[ContractGroundTruth],
    run_id: str = "",
    llm_judge_results: dict[str, Any] | None = None,
) -> None:
    """Fallback: save raw results when report generation fails."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    import datetime as _dt
    ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    prefix = f"raw_{run_id}_{ts}" if run_id else f"raw_{ts}"
    raw_path = OUTPUT_DIR / f"{prefix}.json"
    gt_map = {c.contract_id: c for c in contracts}
    raw_data = {
        "audit_results": [
            {
                "contract_id": r.contract_id,
                "status": r.status,
                "error": r.error,
                "latency_s": r.latency_s,
                "vuln_type_detected": r.vuln_type_detected,
                "final_report": r.final_report,
                "ground_truth": (gt_map.get(r.contract_id) and gt_map[r.contract_id].vulnerability_types()) or [],
                **({
                    "llm_judge_match": getattr(llm_judge_results.get(r.contract_id), 'match', None) if llm_judge_results else None,
                    "llm_judge_verdict": getattr(llm_judge_results.get(r.contract_id), 'verdict', None) if llm_judge_results else None,
                    "llm_judge_confidence": getattr(llm_judge_results.get(r.contract_id), 'confidence', None) if llm_judge_results else None,
                    "llm_judge_reasoning": getattr(llm_judge_results.get(r.contract_id), 'reasoning', None) if llm_judge_results else None,
                } if llm_judge_results else {}),
            }
            for r in audit_results
        ],
        "fix_results": [r.to_dict() for r in fix_results],
    }
    raw_path.write_text(json.dumps(raw_data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"  Raw results saved: {raw_path}")


def _compute_and_save(
    audit_results: list[AuditResult],
    fix_results: list[FixResult],
    contracts: list[ContractGroundTruth],
    mode: str,
    run_id: str,
    sandbox_results: dict | None = None,
    static_results: dict | None = None,
    track_limitations: bool = False,
    llm_judge_results: dict[str, Any] | None = None,
) -> None:
    """Compute metrics, generate reports, and save to disk."""
    gt_map = {c.contract_id: c for c in contracts}

    # Detection metrics (with optional LLM judge results)
    det = compute_detection_metrics(
        audit_results, gt_map,
        llm_judge_results=llm_judge_results,
    )

    # Fix metrics
    fix = compute_fix_metrics(fix_results, sandbox_results, static_results)

    # Performance metrics
    perf = compute_performance_metrics(audit_results, fix_results)

    # Composite
    composite = compute_composite(det, fix, perf)

    # Limitations analysis
    limitations: dict[str, Any] | None = None
    if track_limitations:
        print("  Analyzing limitations & failure scenarios...")
        try:
            lim_report = analyze_limitations(audit_results, gt_map)
            limitations = lim_report.to_dict()
            print(f"  Found {lim_report.total_failures} failure/limitation records")
        except Exception as e:
            print(f"  [WARN] Limitations analysis failed: {e}")

    # Metadata
    meta = {
        "mode": mode,
        "total_contracts": len(contracts),
        "audit_total": len(audit_results),
        "fix_total": len(fix_results),
        "sources": list({c.source for c in contracts}),
    }

    # Generate reports
    md = generate_markdown_report(
        composite, det, perf, meta,
    )
    json_data = generate_json_report(
        composite, det, perf, meta,
    )

    # Save
    md_path, json_path = save_report(md, json_data, run_id)

    print(f"\n{'=' * 72}")
    print(f"  Verdict: {composite.verdict}  |  Score: {composite.total_score:.1f}/100")
    print(f"  Detection F1: {det.f1_score:.3f}")
    print(f"  Report: {md_path}")
    print(f"  Report (JSON): {json_path}")
    print(f"{'=' * 72}")

    # Per-contract details
    per_contract = []
    for r in audit_results:
        gt = gt_map.get(r.contract_id)
        entry = {
            "contract_id": r.contract_id,
            "status": r.status,
            "model_id": r.model_id,
            "findings_count": r.findings_count,
            "detected_vuln_types": r.vuln_type_detected,
            "annotated_vuln_types": gt.vulnerability_types() if gt else [],
            "is_safe": gt.is_safe if gt else None,
            "severity": r.risk_level,
            "latency_s": r.latency_s,
            "sandbox_passed": r.sandbox_passed,
            "sandbox_category": r.sandbox_category,
            "sandbox_eligible": r.sandbox_eligible,
            "sandbox_error_type": r.sandbox_error_type,
            "sandbox_error_detail": r.sandbox_error_detail,
            "token_usage": r.token_usage,
            "error": r.error,
        }
        if gt:
            entry["ground_truth_quality"] = gt.source
            entry["difficulty"] = gt.max_vuln_difficulty()
            entry["known_limitations"] = gt.known_limitations

        # Attach LLM judge result if available
        if llm_judge_results:
            jr = llm_judge_results.get(r.contract_id)
            if jr is not None:
                entry["llm_judge_match"] = getattr(jr, 'match', None)
                entry["llm_judge_verdict"] = getattr(jr, 'verdict', None)
                entry["llm_judge_confidence"] = round(getattr(jr, 'confidence', 0.0), 4)
                entry["llm_judge_reasoning"] = getattr(jr, 'reasoning', None)

        per_contract.append(entry)

    detail_path = OUTPUT_DIR / f"per_contract_{run_id}.json" if run_id else OUTPUT_DIR / "per_contract.json"
    detail_path.parent.mkdir(parents=True, exist_ok=True)
    detail_path.write_text(
        json.dumps(per_contract, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"  Per-contract details: {detail_path}")


# ============================================================================
# CLI
# ============================================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="AutoAudit Agent Evaluation — v2.0 comprehensive evaluator"
    )
    parser.add_argument(
        "--mode", type=str, default=DEFAULT_AUDIT_MODE,
        choices=("quick", "deep"),
        help="Audit mode: quick (LLM+RAG only) or deep (with Docker sandbox)",
    )
    parser.add_argument(
        "--limit", type=int, default=0,
        help="Maximum number of contracts to evaluate (0 = unlimited, overrides --safe-count + --vuln-count)",
    )
    parser.add_argument(
        "--safe-count", type=int, default=0,
        help="Number of safe (known-bug-free) contracts to include (default: 0)",
    )
    parser.add_argument(
        "--vuln-count", type=int, default=0,
        help="Number of vulnerable contracts to include (default: 0, but if both --safe-count and --vuln-count are 0, --limit vulnerable-only contracts are used)",
    )
    parser.add_argument(
        "--full", action="store_true",
        help="Evaluate all available contracts (overrides --limit)",
    )
    parser.add_argument(
        "--vuln-type", type=str, default=None, action="append",
        dest="vuln_types",
        help="Only evaluate specific vulnerability types. Repeatable.",
    )
    parser.add_argument(
        "--with-fix", action="store_true", dest="run_fix", default=False,
        help="Enable fix pipeline evaluation (disabled by default)",
    )
    parser.add_argument(
        "--detect-only", action="store_true",
        help="Only run detection evaluation (now the default behavior)",
    )
    parser.add_argument(
        "--concurrency", type=int, default=4,
        help="Max concurrent API requests (default: 4)",
    )
    parser.add_argument(
        "--run-id", type=str, default="",
        help="Custom run identifier for report filenames",
    )
    parser.add_argument(
        "--track-limitations", action="store_true", default=False,
        help="Enable limitations/failure analysis tracking",
    )
    parser.add_argument(
        "--source", type=str, default=None,
        help="Only evaluate a specific data source (e.g. 'verified')",
    )
    parser.add_argument(
        "--llm-judge", action="store_true", default=False,
        help="Use LLM to judge audit report correctness against ground truth "
             "(replaces fragile vuln_type extraction from final_report)",
    )

    # Cross-model arguments
    parser.add_argument(
        "--cross-model", action="store_true", default=False,
        help="Run cross-model comparison evaluation",
    )
    parser.add_argument(
        "--models", type=str, default=None,
        help="Comma-separated model IDs (e.g. 'claude-sonnet-5,gpt-4o,deepseek-v4-pro')",
    )
    parser.add_argument(
        "--preset", type=str, default="default",
        choices=("default", "budget", "full", "claude", "openai"),
        help="Predefined model set for cross-model comparison",
    )

    args = parser.parse_args()

    limit = 0 if args.full else args.limit
    run_fix = args.run_fix and not args.detect_only  # --with-fix enables fix (default: detect-only)
    safe_count = args.safe_count
    vuln_count = args.vuln_count

    # Resolve cross-model config
    models = None
    if args.cross_model:
        models = _resolve_models(args)
        mode = args.mode  # respect user's mode choice (quick/deep)
    else:
        mode = args.mode

    return run_full_evaluation(
        mode=mode,
        max_contracts=limit,
        vuln_types=args.vuln_types,
        run_fix=run_fix,
        detect_only=args.detect_only,
        concurrency=args.concurrency,
        run_id=args.run_id,
        track_limitations=args.track_limitations,
        cross_model=args.cross_model,
        models=models,
        source=args.source,
        use_llm_judge=args.llm_judge,
        safe_count=safe_count,
        vuln_count=vuln_count,
    )


if __name__ == "__main__":
    raise SystemExit(main())
