#!/usr/bin/env python3
"""
AutoAudit Step-by-Step Evaluation CLI.

Runs the complete KG → RAG → LLM Classification → LLM Judge → Sandbox PoC
pipeline on test cases from rag/test_cases.json, saving per-stage outputs.

Usage:
    # Single model, quick mode (no sandbox), 5 cases
    python eval/scripts/step_eval.py --model deepseek-v4-pro --mode quick --limit 5

    # Full 50 cases, deep mode (with Docker sandbox)
    python eval/scripts/step_eval.py --mode deep --limit 50

    # Cross-model comparison (3 models, 10 cases)
    python eval/scripts/step_eval.py --cross-model --models deepseek-v4-pro,kimi-k2.6,glm-5.1 --limit 10

    # Skip specific stages
    python eval/scripts/step_eval.py --skip stage1,stage5 --limit 20

    # Test a single case with verbose output
    python eval/scripts/step_eval.py --case-id 1 --verbose

Requirements:
    - Python 3.10+
    - API key in environment (DEEPSEEK_API_KEY, SILICONFLOW_API_KEY, etc.)
    - Docker + Foundry sandbox image (for --mode deep)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

# Path setup
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

# Auto-load .env file (eval/.env) so DEEPSEEK_API_KEY, OPENAI_API_KEY, etc.
# are available without manual sourcing.
try:
    from dotenv import load_dotenv
    _env_path = Path(__file__).resolve().parent.parent / ".env"
    if _env_path.exists():
        load_dotenv(_env_path)
except ImportError:
    pass  # python-dotenv not installed — env vars must be set manually

from eval.pipeline.step_runner import StepRunner
from eval.pipeline.step_evaluator import StepEvaluator
from eval.pipeline.llm_judge import LLMJudge


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AutoAudit Step-by-Step Evaluation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python eval/scripts/step_eval.py --model deepseek-v4-pro --mode quick --limit 5
  python eval/scripts/step_eval.py --cross-model --models deepseek-v4-pro,kimi-k2.6 --limit 10
  python eval/scripts/step_eval.py --case-id 1 --verbose
  python eval/scripts/step_eval.py --mode deep --limit 5 --agent-loop
        """,
    )

    # Model selection
    parser.add_argument("--model", type=str, default="deepseek-v4-pro",
                       help="Model ID for single-model evaluation (default: deepseek-v4-pro)")
    parser.add_argument("--cross-model", action="store_true",
                       help="Enable cross-model comparison")
    parser.add_argument("--models", type=str, default="deepseek-v4-pro,kimi-k2.6,glm-5.1",
                       help="Comma-separated model IDs for cross-model (default: deepseek-v4-pro,kimi-k2.6,glm-5.1)")

    # Execution mode
    parser.add_argument("--mode", type=str, default="quick", choices=["quick", "deep"],
                       help="Evaluation mode: quick (no sandbox) or deep (Docker sandbox)")
    parser.add_argument("--agent-loop", action="store_true",
                       help="Enable agent feedback loop (sandbox reflection + refinement)")

    # Input control
    parser.add_argument("--test-file", type=str, default="",
                       help="Path to test cases JSON (default: rag/test_cases.json)")
    parser.add_argument("--limit", type=int, default=0,
                       help="Max test cases to run (0 = all)")
    parser.add_argument("--case-id", type=int, default=0,
                       help="Run a single test case by case_id")
    parser.add_argument("--top-k", type=int, default=5,
                       help="RAG retrieval top-K (default: 5)")

    # Output control
    parser.add_argument("--output-dir", type=str, default="",
                       help="Output directory for results (default: eval/output/step_results/)")
    parser.add_argument("--verbose", "-v", action="store_true",
                       help="Verbose output")
    parser.add_argument("--skip", type=str, default="",
                       help="Comma-separated stages to skip: stage0,stage1,stage2,stage3,stage4,stage5")

    # API config
    parser.add_argument("--api-key", type=str, default="",
                       help="API key for LLM provider (or set env var)")
    parser.add_argument("--base-url", type=str, default="",
                       help="Base URL for LLM API")
    parser.add_argument("--judge-model", type=str, default="",
                       help="Model for LLM Judge (default: same as --model)")

    args = parser.parse_args()

    # Resolve test file
    test_file = args.test_file or str(_PROJECT_ROOT / "rag" / "test_cases.json")
    if not Path(test_file).exists():
        print(f"ERROR: Test file not found: {test_file}")
        sys.exit(1)

    # Resolve skip stages
    skip_stages = set()
    if args.skip:
        skip_stages = {s.strip() for s in args.skip.split(",") if s.strip()}

    # Resolve output dir
    output_dir = args.output_dir or str(_PROJECT_ROOT / "eval" / "output" / "step_results")

    # Resolve API config
    api_key = args.api_key or ""
    base_url = args.base_url or ""

    # ── Single case mode ────────────────────────────────────────────
    if args.case_id > 0:
        _run_single_case(args.case_id, test_file, args.model, args.mode,
                        api_key, base_url, skip_stages, args.top_k, args.verbose)
        return

    # ── Cross-model mode ────────────────────────────────────────────
    if args.cross_model:
        models = [m.strip() for m in args.models.split(",") if m.strip()]
        if len(models) < 2:
            print("ERROR: --cross-model requires at least 2 models")
            sys.exit(1)

        print(f"\n{'=' * 72}")
        print(f"  Cross-Model Step Evaluation")
        print(f"  Models: {', '.join(models)}")
        print(f"  Mode: {args.mode}")
        print(f"  Limit: {args.limit or 'all'}")
        print(f"{'=' * 72}")

        runner = StepRunner(
            model=models[0],
            mode=args.mode,
            api_key=api_key,
            base_url=base_url,
            skip_stages=skip_stages,
            top_k=args.top_k,
            output_dir=output_dir,
        )
        comparison = runner.run_cross_model(
            models=models,
            test_cases_path=test_file,
            limit=args.limit,
        )

        # Print cross-model summary
        _print_cross_model_summary(comparison)
        return

    # ── Single model mode ───────────────────────────────────────────
    print(f"\n{'=' * 72}")
    print(f"  Step-by-Step Evaluation")
    print(f"  Model: {args.model}")
    print(f"  Mode: {args.mode}")
    print(f"  Test file: {test_file}")
    print(f"  Limit: {args.limit or 'all'}")
    print(f"  Agent loop: {args.agent_loop}")
    print(f"{'=' * 72}")

    runner = StepRunner(
        model=args.model,
        mode=args.mode,
        api_key=api_key,
        base_url=base_url,
        skip_stages=skip_stages,
        top_k=args.top_k,
        output_dir=output_dir,
    )
    results, metrics = runner.run_all(
        test_cases_path=test_file,
        limit=args.limit,
        save_per_case=True,
    )

    # Also run LLM meta-analysis on the results
    if args.limit >= 5:
        print("\n  Running LLM meta-analysis on evaluation results...")
        _run_meta_analysis(metrics, args.model, api_key, base_url, output_dir)


# ---------------------------------------------------------------------------
# Single case runner
# ---------------------------------------------------------------------------


def _run_single_case(
    case_id: int,
    test_file: str,
    model: str,
    mode: str,
    api_key: str,
    base_url: str,
    skip_stages: set,
    top_k: int,
    verbose: bool,
) -> None:
    """Run pipeline on a single test case with verbose output."""
    with open(test_file, encoding="utf-8") as f:
        cases = json.load(f)

    case = None
    for c in cases:
        if c.get("case_id") == case_id:
            case = c
            break

    if case is None:
        print(f"ERROR: case_id={case_id} not found in {test_file}")
        sys.exit(1)

    print(f"\n  Running single case: [{case_id}] {case['name']}")
    print(f"  Ground truth: {case['ground_truth']}")
    print(f"  Code length: {len(case.get('code', ''))} chars")

    evaluator = StepEvaluator(
        model=model,
        api_key=api_key,
        base_url=base_url,
        mode=mode,
        skip_stages=skip_stages,
        top_k=top_k,
    )
    result = evaluator.evaluate_case(case, case_index=1)

    if verbose:
        print("\n" + "=" * 60)
        print("  FULL RESULT (verbose)")
        print("=" * 60)
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))


# ---------------------------------------------------------------------------
# Meta-analysis: LLM reviews the evaluation results
# ---------------------------------------------------------------------------


def _run_meta_analysis(
    metrics: Any,
    model: str,
    api_key: str,
    base_url: str,
    output_dir: str,
) -> None:
    """Send aggregate metrics to an LLM for high-level analysis."""
    try:
        judge = LLMJudge(
            api_key=api_key,
            base_url=base_url,
            model=model,
        )
        client = judge._get_client()
        if client is None:
            print("  (No LLM client available for meta-analysis)")
            return

        js = metrics.judge_stats
        cm = metrics.core_metrics
        lim = metrics.limitations

        prompt = f"""You are an evaluation framework analyst. Review these step-by-step
vulnerability detection evaluation results and identify:

1. Which stages are the weakest links in the pipeline?
2. Which vulnerability types had the worst accuracy?
3. What are the top 3 recommendations to improve the system?
4. Is the sandbox verification adding value or not?

## Metrics Summary
- Total cases: {metrics.total_cases}
- LLM Judge match rate: {js.get('match_rate', 0):.1%}
- Strict match rate: {js.get('strict_match_rate', 0):.1%}
- Avg confidence: {js.get('avg_confidence', 0):.3f}
- PoC success rate: {cm.get('poc_exec_success_rate', 0):.1%}
- False positives: {cm.get('false_positives', 0)}
- False negatives: {cm.get('false_negatives', 0)}
- Avg per case: {cm.get('avg_execution_time_s', 0):.1f}s

## Per-Type Accuracy
{json.dumps(js.get('by_vuln_type', {}), indent=2)}

## Limitations
- RAG blind spots: {len(lim.get('rag_blind_spots', []))}
- PoC compile failures: {len(lim.get('poc_compile_failures', []))}
- Sandbox timeouts: {len(lim.get('sandbox_timeouts', []))}
- Needs manual review: {len(lim.get('needs_manual_review', []))}

## Stage Success Rates
{json.dumps(metrics.stage_success_rates, indent=2)}

Respond with a structured analysis in JSON format:
{{"weakest_stages": [...], "worst_types": [...], "top_recommendations": [...], "sandbox_value": "..."}}"""

        resp = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": "You are an evaluation framework analyst. Respond in JSON."},
                {"role": "user", "content": prompt},
            ],
            temperature=0.1,
            max_tokens=1024,
            timeout=60,
        )
        raw = resp.choices[0].message.content or ""

        # Save meta-analysis
        import re
        import json as _json
        meta_path = Path(output_dir) / "meta_analysis.json"
        analysis = {"raw_response": raw}
        # Try parse JSON
        for m in re.finditer(r"\{[\s\S]*?\}", raw):
            try:
                parsed = _json.loads(m.group())
                analysis["parsed"] = parsed
                break
            except _json.JSONDecodeError:
                pass

        with open(meta_path, "w", encoding="utf-8") as f:
            _json.dump(analysis, f, ensure_ascii=False, indent=2)
        print(f"  Meta-analysis saved to: {meta_path}")

    except Exception as e:
        print(f"  Meta-analysis failed: {e}")


# ---------------------------------------------------------------------------
# Cross-model summary printer
# ---------------------------------------------------------------------------


def _print_cross_model_summary(comparison: dict) -> None:
    """Print a cross-model comparison summary."""
    print(f"\n{'=' * 72}")
    print(f"  CROSS-MODEL COMPARISON SUMMARY")
    print(f"{'=' * 72}")

    per_model = comparison.get("per_model", {})
    if not per_model:
        print("  No data available")
        return

    # Header
    print(f"  {'Model':<30} {'Match Rate':>10} {'Sandbox':>10} {'Avg Time':>10}")
    print(f"  {'-'*60}")

    for model_id, data in sorted(per_model.items(),
                                  key=lambda x: x[1].get("detection", {}).get("match_rate", 0),
                                  reverse=True):
        det = data.get("detection", {})
        sb = data.get("execution", {})
        lat = data.get("latency", {})

        print(f"  {model_id:<30} {det.get('match_rate', 0):>9.1%} "
              f"{sb.get('sandbox_rate', 0):>9.1%} "
              f"{lat.get('avg_per_case_s', 0):>9.1f}s")

    print(f"  {'=' * 72}")

    # Best per dimension
    dims = comparison.get("dimensions", {})
    if dims:
        print(f"\n  Best per dimension:")
        for dim_name in ["detection", "execution", "latency", "cost"]:
            scores = dims.get(dim_name, {})
            if scores:
                best = max(scores, key=scores.get)
                print(f"    {dim_name}: {best} ({scores[best]:.3f})")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    main()
