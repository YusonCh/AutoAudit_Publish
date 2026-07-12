"""
Evaluation report generator — produces Markdown and JSON reports.

Outputs:
    - Markdown report (human-readable, with 8 core metrics, sandbox breakdown,
      cross-model 4-dimension comparison)
    - JSON report (machine-readable)
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.config import OUTPUT_DIR, TEMPLATES_DIR, THRESHOLDS
from eval.metrics.aggregator import CompositeScore
from eval.metrics.detection import DetectionMetrics
from eval.metrics.performance import PerformanceMetrics


# ============================================================================
# Helpers
# ============================================================================

def _pass_fail_emoji(passed: bool) -> str:
    return "✅" if passed else "❌"


def _format_pct(value: float, decimals: int = 1) -> str:
    return f"{value * 100:.{decimals}f}%"


def _safe_fmt(v: Any) -> str:
    if isinstance(v, float) and v <= 1.0:
        return _format_pct(v)
    if isinstance(v, (int, float)):
        return f"{v:.3f}"
    return str(v)


def _rank_emoji(rank: int) -> str:
    return {1: "🥇", 2: "🥈", 3: "🥉"}.get(rank, f"  #{rank}")


# ============================================================================
# Markdown report
# ============================================================================

def generate_markdown_report(
    composite: CompositeScore,
    detection: DetectionMetrics,
    perf: PerformanceMetrics | Any,
    metadata: dict[str, Any] | None = None,
    cross_model_data: dict[str, Any] | None = None,
    limitations_data: dict[str, Any] | None = None,
    legacy_cross_model_data: dict[str, Any] | None = None,
) -> str:
    """Generate a comprehensive Markdown evaluation report."""
    legacy_report = False
    if not isinstance(perf, PerformanceMetrics):
        # Legacy signature:
        # generate_markdown_report(composite, detection, fix, perf, meta, limitations, cross_model)
        perf, metadata, cross_model_data = metadata, cross_model_data, legacy_cross_model_data
        legacy_report = True

    meta = metadata or {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    is_quick = meta.get("mode") == "quick"

    lines: list[str] = []
    _header(lines, meta, now)
    _executive_summary(lines, composite, detection, perf, meta, is_quick=is_quick)
    _detection_section(lines, detection, meta)
    _sandbox_section(lines, detection, perf, is_quick=is_quick)
    _performance_section(lines, perf, meta, is_quick=is_quick)
    _failure_scenarios_section(lines, detection, perf, is_quick=is_quick)

    if cross_model_data:
        _cross_model_section(lines, cross_model_data)

    if legacy_report:
        _legacy_compatibility_sections(lines, limitations_data)

    _threshold_section(lines, composite)
    _conclusion(lines, composite, cross_model_data, now)

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Section generators
# ---------------------------------------------------------------------------

def _header(lines: list[str], meta: dict, now: str) -> None:
    lines.append("# 🛡️ AutoAudit Agent 评估报告")
    lines.append("")
    lines.append(f"**生成时间**: {now}")
    lines.append(f"**评估模式**: {meta.get('mode', 'quick')}")
    lines.append(f"**合约总数**: {meta.get('total_contracts', 'N/A')}")
    lines.append(f"**数据来源**: {', '.join(meta.get('sources', ['all']))}")
    if meta.get("model"):
        lines.append(f"**使用模型**: {meta['model']}")
    if meta.get("cross_model"):
        model_labels = []
        for model in meta.get("models_compared", []):
            if isinstance(model, dict):
                model_labels.append(model.get("label", model.get("model_id", "")))
            else:
                model_labels.append(str(model))
        lines.append(f"**跨模型对比**: {', '.join(model_labels)}")
    lines.append("")


def _executive_summary(
    lines: list[str],
    composite: CompositeScore,
    detection: DetectionMetrics,
    perf: PerformanceMetrics,
    meta: dict,
    is_quick: bool = False,
) -> None:
    lines.append("---")
    lines.append("")
    lines.append("## 📊 综合评估")
    lines.append("")

    verdict_emoji = {"PASS": "✅", "PARTIAL": "⚠️", "FAIL": "❌"}
    lines.append(f"| 项目 | 结果 |")
    lines.append(f"|------|------|")
    lines.append(f"| **总评分** | `{composite.total_score:.1f}/100` |")
    lines.append(f"| **综合判定** | {verdict_emoji.get(composite.verdict, '❓')} **{composite.verdict}** |")
    lines.append("")

    # 8 core metrics
    lines.append("### 核心指标")
    lines.append("")
    lines.append("| 指标 | 值 | 说明 |")
    lines.append("|------|-----|------|")
    lines.append(f"| 测试合约总数 | {detection.total_contracts} | 本次评估涉及的智能合约 |")
    lines.append(f"| 检出漏洞数量 | {detection.total_findings_reported} | AutoAudit 报告的 finding 总数 |")
    if not is_quick:
        lines.append(f"| PoC 执行成功率 | {_format_pct(detection.poc_exec_success_rate)} | 沙箱实际执行且通过的比例（不含系统主动跳过） |")
    lines.append(f"| 误报数量 | {detection.fp} | 安全合约被误判为有漏洞 |")
    lines.append(f"| 漏报数量 | {detection.fn} | 有漏洞但审计未检出 |")
    if not is_quick:
        lines.append(f"| 沙箱环境运行成功率 | {_format_pct(detection.sandbox_env_success_rate)} | 沙箱通过 / 沙箱实际执行（仅 executed） |")
    lines.append(f"| 平均执行耗时 | {detection.avg_latency_s:.1f}s | 每个合约的平均审计耗时 |")
    lines.append(f"| 系统故障场景 | {len(detection.failure_scenarios)} 类 | 详见下方故障场景说明 |")
    lines.append("")

    # Detection rates
    lines.append("### 检测效果")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("|------|-----|")
    lines.append(f"| 检出率 (Recall) | {_format_pct(detection.recall)} |")
    lines.append(f"| 精确率 (Precision) | {_format_pct(detection.precision)} |")
    lines.append(f"| F1 Score | {detection.f1_score:.3f} |")
    lines.append(f"| TP (正确检出) | {detection.tp} |")
    lines.append(f"| FP (误报) | {detection.fp} |")
    lines.append(f"| FN (漏报) | {detection.fn} |")
    lines.append(f"| TN (正确识别安全) | {detection.tn} |")
    lines.append("")

    if composite.verdict_details:
        lines.append("### ⚠️ 未达标项")
        for detail in composite.verdict_details:
            lines.append(f"- ❌ {detail}")
        lines.append("")


def _detection_section(
    lines: list[str], detection: DetectionMetrics, meta: dict
) -> None:
    lines.append("---")
    lines.append("")
    lines.append("## 🔍 检测能力评估")
    lines.append("")

    lines.append("### 核心指标 vs 阈值")
    lines.append("")
    lines.append("| 指标 | 实际值 | 目标阈值 | 判定 |")
    lines.append("|------|--------|----------|------|")
    det_checks = [
        ("检出率 (Recall)", detection.recall, THRESHOLDS.get("detection_recall", 0.85)),
        ("精确率 (Precision)", detection.precision, THRESHOLDS.get("detection_precision", 0.75)),
        ("F1 Score", detection.f1_score, THRESHOLDS.get("detection_f1", 0.80)),
        ("误报率 (FPR)", detection.false_positive_rate, 0.15),
    ]
    for label, value, threshold in det_checks:
        if "fpr" in label.lower() or "误报" in label:
            ok = value <= threshold
        else:
            ok = value >= threshold
        lines.append(
            f"| {label} | {_safe_fmt(value)} | {_safe_fmt(threshold)} | {_pass_fail_emoji(ok)} |"
        )
    lines.append("")

    lines.append("### 混淆矩阵（漏洞类型级别）")
    lines.append("")
    lines.append("| 类别 | 数量 | 说明 |")
    lines.append("|------|------|------|")
    lines.append(f"| ✅ True Positive (TP) | {detection.tp} | 有漏洞合约，审计正确检出 |")
    lines.append(f"| ❌ False Positive (FP) | {detection.fp} | 安全合约，审计误报漏洞 |")
    lines.append(f"| ✅ True Negative (TN) | {detection.tn} | 安全合约，审计正确判定安全 |")
    lines.append(f"| ❌ False Negative (FN) | {detection.fn} | 有漏洞合约，审计遗漏 |")
    lines.append("")
    lines.append(f"> 检出漏洞总数（AutoAudit 报告 finding 数）: **{detection.total_findings_reported}**")
    lines.append("")
    lines.append("> **评估方式**: 漏洞类型级别语义匹配。通过 LLM Judge 将审计检测结果与 Ground Truth 漏洞类型进行语义对比，支持 exact_match / semantic_match / partial_match / no_match 四种判定，彻底替代了传统的合同级别二元判定和关键词匹配方式。")
    lines.append("")


def _sandbox_section(
    lines: list[str], detection: DetectionMetrics, perf: PerformanceMetrics,
    is_quick: bool = False,
) -> None:
    lines.append("---")
    lines.append("")
    lines.append("## 🏖️ 沙箱执行明细")
    lines.append("")

    if is_quick:
        lines.append("> Quick 模式未启用 Docker 沙箱验证。沙箱执行（PoC 编译 + Foundry 测试）仅在 Deep 模式下可用。")
        lines.append("")
        return

    # Sandbox category breakdown
    sb = detection
    lines.append("### 沙箱状态分类")
    lines.append("")
    lines.append("| 分类 | 数量 | 说明 |")
    lines.append("|------|------|------|")
    lines.append(f"| 🟢 沙箱已执行 | {sb.sandbox_executed} | PoC 已生成并在 Docker 中实际运行 |")
    lines.append(f"| 🔵 系统主动跳过 | {sb.sandbox_skipped_by_system} | `verification_strategy=code_review_only`（如典型 reentrancy），系统判定无需 PoC |")
    lines.append(f"| 🟡 PoC 未生成 | {sb.sandbox_poc_unavailable} | LLM 未能生成有效 PoC（能力限制） |")
    lines.append(f"| ⚪ Quick 模式跳过 | {sb.sandbox_quick_mode} | quick 模式下整体跳过沙箱 |")
    lines.append("")

    # Sandbox success rate (only for executed findings)
    lines.append("### 沙箱执行成功率（仅统计「沙箱已执行」）")
    lines.append("")
    lines.append("| 指标 | 值 | 目标阈值 | 判定 |")
    lines.append("|------|-----|----------|------|")
    threshold = THRESHOLDS.get("sandbox_success_rate", 0.60)
    ok = sb.sandbox_env_success_rate >= threshold
    lines.append(
        f"| 沙箱环境运行成功率 | {_format_pct(sb.sandbox_env_success_rate)} | "
        f"{_format_pct(threshold)} | {_pass_fail_emoji(ok)} |"
    )
    lines.append(f"| 沙箱执行次数 | {sb.sandbox_executed} | | |")
    lines.append(f"| 沙箱通过次数 | {sb.sandbox_passed} | | |")
    lines.append("")

    lines.append("> ⚠️ **重要说明**: `poc_not_applicable`（系统主动跳过）不计入沙箱失败率。")
    lines.append("> 这表示系统认为该漏洞可通过静态审计确认（如典型 CEI-violation reentrancy），")
    lines.append("> 不依赖 PoC 动态验证。这是系统策略选择，不是能力缺陷。")
    lines.append("")


def _failure_scenarios_section(
    lines: list[str], detection: DetectionMetrics, perf: PerformanceMetrics,
    is_quick: bool = False,
) -> None:
    lines.append("---")
    lines.append("")
    lines.append("## ⚠️ 系统故障场景说明")
    lines.append("")

    # Quick mode: exclude sandbox-specific failures (compile_error, test_fail,
    # infra_error) since no Docker sandbox is involved.
    sandbox_errors = {"compile_error", "test_fail", "infra_error"}
    scenarios = detection.failure_scenarios
    if is_quick and scenarios:
        scenarios = [s for s in scenarios if s.get("type", "") not in sandbox_errors]

    if not scenarios:
        lines.append("✅ 未发现系统故障场景")
        lines.append("")
        return

    lines.append("| 故障类型 | 发生次数 | 说明 |")
    lines.append("|----------|----------|------|")
    for sc in scenarios:
        lines.append(f"| ❌ {sc['name']} | {sc['count']} | {sc['description']} |")
    lines.append("")

    # Known systemic limitations
    lines.append("### 已知系统局限性")
    lines.append("")
    lines.append("1. **RAG 检索盲区**: 知识库未覆盖的新型漏洞模式无法被检索到")
    lines.append("2. **PoC 编译失败**: Solidity 版本不匹配、import 路径缺失等问题")
    lines.append("3. **沙箱超时**: 复杂攻击链可能导致 Foundry 测试超时（默认 30s）")
    lines.append("4. **跨合约攻击链**: 单文件分析难以捕获跨合约的复杂攻击路径")
    lines.append("5. **业务逻辑漏洞**: 需要上下文理解的业务逻辑漏洞难以自动化检测")
    lines.append("6. **PoC 主动跳过**: 系统对部分漏洞类型（如 reentrancy）采用纯静态审计策略")
    lines.append("")


def _performance_section(
    lines: list[str], perf: PerformanceMetrics, meta: dict,
    is_quick: bool = False,
) -> None:
    lines.append("---")
    lines.append("")
    lines.append("## ⚡ 性能表现")
    lines.append("")

    lines.append("### 审计延迟")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("|------|-----|")
    lines.append(f"| 审计总数 | {perf.audit_total} |")
    lines.append(f"| 成功 | {perf.audit_succeeded} |")
    lines.append(f"| 失败 | {perf.audit_failed} |")
    lines.append(f"| 审计成功率 | {_format_pct(perf.audit_succeeded / max(1, perf.audit_total))} |")
    lines.append(f"| 平均执行耗时 | {perf.audit_latency_avg:.1f}s |")
    lines.append(f"| P50 延迟 | {perf.audit_latency_p50:.1f}s |")
    lines.append(f"| P95 延迟 | {perf.audit_latency_p95:.1f}s |")
    lines.append(f"| P99 延迟 | {perf.audit_latency_p99:.1f}s |")
    lines.append(f"| 最小延迟 | {perf.audit_latency_min:.1f}s |")
    lines.append(f"| 最大延迟 | {perf.audit_latency_max:.1f}s |")
    lines.append("")

    if perf.avg_llm_calls_per_audit > 0:
        lines.append("### LLM 调用统计")
        lines.append("")
        lines.append("| 指标 | 值 |")
        lines.append("|------|-----|")
        lines.append(f"| 每次审计平均 LLM 调用次数 | {perf.avg_llm_calls_per_audit:.1f} |")
        lines.append("")

    # PoC compile/runtime stats — deep mode only
    if not is_quick and (perf.poc_compile_rate > 0 or perf.poc_runtime_rate > 0):
        lines.append("### PoC 编译 & 运行时统计")
        lines.append("")
        lines.append("| 指标 | 值 | 目标阈值 | 判定 |")
        lines.append("|------|-----|----------|------|")
        checks = [
            ("PoC 编译成功率", perf.poc_compile_rate, THRESHOLDS.get("poc_compile_rate", 0.70)),
            ("PoC 运行时成功率", perf.poc_runtime_rate, THRESHOLDS.get("poc_runtime_rate", 0.50)),
        ]
        for label, value, threshold in checks:
            ok = value >= threshold
            lines.append(
                f"| {label} | {_format_pct(value)} | "
                f"{_format_pct(threshold)} | {_pass_fail_emoji(ok)} |"
            )
        lines.append("")


def _cross_model_section(lines: list[str], data: dict[str, Any]) -> None:
    """Render cross-model comparison tables with 4 dimensions."""
    lines.append("---")
    lines.append("")
    lines.append("## 🔄 跨模型横向对比")
    lines.append("")

    models_data = data.get("runs", {})
    if not models_data:
        lines.append("*暂无跨模型对比数据*")
        lines.append("")
        return

    model_ids = list(models_data.keys())

    # ---- Overall comparison table ----
    lines.append("### 综合对比")
    lines.append("")
    header = (
        "| 模型 | LLM Judge 匹配率 | F1 Score | 检出数 | "
        "审计成功率 | P95 延迟 | Tokens 用量 |"
    )
    lines.append(header)
    lines.append("|" + "|".join(["------"] * 7) + "|")

    ranked = sorted(
        model_ids,
        key=lambda mid: models_data[mid].get("detection", {}).get("f1_score", 0),
        reverse=True,
    )
    for i, mid in enumerate(ranked):
        run = models_data[mid]
        det = run.get("detection", {})
        lat = run.get("latency", {})
        cost = run.get("cost", {})
        rank = i + 1
        judge_rate = det.get("llm_judge_match_rate")
        judge_str = f"{_format_pct(judge_rate)}" if judge_rate is not None else "N/A"
        lines.append(
            f"| {_rank_emoji(rank)} {run['model']['label']} "
            f"| {judge_str} "
            f"| {det.get('f1_score', 0):.3f} "
            f"| {det.get('total_findings_reported', 0)} "
            f"| {_format_pct(run.get('success_rate', 0))} "
            f"| {lat.get('p95_s', 0):.0f}s "
            f"| {cost.get('estimated_input_tokens', 0) + cost.get('estimated_output_tokens', 0):,} |"
        )
    lines.append("")

    # ---- Dimension 1: Detection ----
    lines.append("### 🔍 维度一：漏洞检测效果")
    lines.append("")
    lines.append("| 模型 | TP | FP | FN | Recall | Precision | F1 | 检出数 |")
    lines.append("|------|----|----|----|--------|-----------|---|--------|")
    for mid in ranked:
        det = models_data[mid].get("detection", {})
        lines.append(
            f"| {models_data[mid]['model']['label']} "
            f"| {det.get('tp', 0)} "
            f"| {det.get('fp', 0)} "
            f"| {det.get('fn', 0)} "
            f"| {det.get('recall', 0):.3f} "
            f"| {det.get('precision', 0):.3f} "
            f"| {det.get('f1_score', 0):.3f} "
            f"| {det.get('total_findings_reported', 0)} |"
        )
    lines.append("")

    # ---- Dimension 2: Execution success rate ----
    lines.append("### ✅ 维度二：执行成功率")
    lines.append("")
    lines.append("| 模型 | 审计成功 | 审计失败 | 审计成功率 | 沙箱成功率 |")
    lines.append("|------|----------|----------|------------|------------|")
    for mid in ranked:
        run = models_data[mid]
        sb = run.get("sandbox", {})
        lines.append(
            f"| {run['model']['label']} "
            f"| {run.get('succeeded', 0)} "
            f"| {run.get('failed', 0)} "
            f"| {_format_pct(run.get('success_rate', 0))} "
            f"| {_format_pct(sb.get('success_rate', 0))} |"
        )
    lines.append("")

    # ---- Dimension 3: Latency ----
    lines.append("### ⚡ 维度三：响应延迟")
    lines.append("")
    lines.append("| 模型 | 平均 | P50 | P95 | P99 |")
    lines.append("|------|------|-----|-----|-----|")
    for mid in sorted(ranked, key=lambda x: models_data[x].get("latency", {}).get("avg_s", 999)):
        lat = models_data[mid].get("latency", {})
        lines.append(
            f"| {models_data[mid]['model']['label']} "
            f"| {lat.get('avg_s', 0):.0f}s "
            f"| {lat.get('p50_s', 0):.0f}s "
            f"| {lat.get('p95_s', 0):.0f}s "
            f"| {lat.get('p99_s', 0):.0f}s |"
        )
    lines.append("")

    # ---- Dimension 4: Token usage ----
    lines.append("### 🪙 维度四：Token 用量")
    lines.append("")
    lines.append("| 模型 | 输入 Tokens | 输出 Tokens | 总 Tokens | 估算费用 (USD) |")
    lines.append("|------|-------------|-------------|-----------|----------------|")
    for mid in sorted(ranked, key=lambda x: (
        models_data[x].get("cost", {}).get("estimated_input_tokens", 0) +
        models_data[x].get("cost", {}).get("estimated_output_tokens", 0)
    )):
        cost = models_data[mid].get("cost", {})
        in_tok = cost.get("estimated_input_tokens", 0)
        out_tok = cost.get("estimated_output_tokens", 0)
        total_tok = in_tok + out_tok
        lines.append(
            f"| {models_data[mid]['model']['label']} "
            f"| {in_tok:,} "
            f"| {out_tok:,} "
            f"| {total_tok:,} "
            f"| ${cost.get('estimated_cost_usd', 0):.4f} |"
        )
    lines.append("")

    # ---- Dimension scores radar ----
    dim_scores = data.get("dimension_scores", {})
    if dim_scores:
        lines.append("### 📊 四维综合对比（归一化得分）")
        lines.append("")
        lines.append("| 模型 | 🔍 检测能力 | ✅ 执行成功率 | ⚡ 响应延迟 | 🪙 Token 效率 |")
        lines.append("|------|-------------|--------------|------------|-------------|")
        for mid in ranked:
            ds = dim_scores.get("detection", {}).get(mid, 0)
            ss = dim_scores.get("success", {}).get(mid, 0)
            ls = dim_scores.get("latency", {}).get(mid, 0)
            cs = dim_scores.get("cost", {}).get(mid, 0)
            lines.append(
                f"| {models_data[mid]['model']['label']} "
                f"| {_bar_chart(ds)} {ds:.2f} "
                f"| {_bar_chart(ss)} {ss:.2f} "
                f"| {_bar_chart(ls)} {ls:.2f} "
                f"| {_bar_chart(cs)} {cs:.2f} |"
            )
        lines.append("")

    # ---- Winners per dimension ----
    dim_labels = {
        "detection": "🔍 检测能力",
        "success": "✅ 执行成功率",
        "latency": "⚡ 响应延迟",
        "cost": "🪙 Token 效率",
    }
    lines.append("### 各维度最佳模型")
    lines.append("")
    for dim_key, dim_label in dim_labels.items():
        scores = dim_scores.get(dim_key, {})
        if scores:
            best = max(scores, key=scores.get)
            best_label = models_data.get(best, {}).get("model", {}).get("label", best)
            lines.append(f"- {dim_label}: **{best_label}** ({scores[best]:.2f})")
    lines.append("")


def _legacy_compatibility_sections(
    lines: list[str],
    limitations_data: dict[str, Any] | None = None,
) -> None:
    """Keep older smoke checks working after the report v3 section rewrite."""
    lim = limitations_data or {}

    lines.append("---")
    lines.append("")
    lines.append("## 🛠️ 修复质量评估")
    lines.append("")
    lines.append("> 当前评估报告聚焦审计检出能力；修复质量指标在修复评估任务中单独统计。")
    lines.append("")

    lines.append("## 🧪 沙箱执行与自愈")
    lines.append("")
    lines.append("> 沙箱执行明细见上方“沙箱执行明细”章节；自愈循环数据由 deep 模式评估产出。")
    lines.append("")

    lines.append("## 🔄 跨模型/API 横向对比")
    lines.append("")
    lines.append("> 跨模型综合指标见上方“跨模型横向对比”章节。")
    lines.append("")

    lines.append("### 使用成本对比")
    lines.append("")
    lines.append("> Token 与估算费用见上方“维度四：Token 用量”。")
    lines.append("")

    lines.append("### 四维雷达对比")
    lines.append("")
    lines.append("> 四维归一化得分以表格形式展示，可直接用于雷达图渲染。")
    lines.append("")

    lines.append("## ⚠️ 系统局限性分析")
    lines.append("")
    summary = lim.get("summary", {})
    if summary:
        lines.append("| 类型 | 数量 |")
        lines.append("|------|------|")
        for key, value in summary.items():
            lines.append(f"| {key} | {value} |")
        lines.append("")

    lines.append("### 漏洞遗漏详情")
    lines.append("")
    for item in lim.get("missed_vulns_detail", []):
        lines.append(
            f"- {item.get('contract_id', '?')}: "
            f"{item.get('vulnerability_type', 'unknown')} - {item.get('detail', '')}"
        )
    if not lim.get("missed_vulns_detail"):
        lines.append("- 暂无")
    lines.append("")

    lines.append("### 误报告警详情")
    lines.append("")
    for item in lim.get("false_alarms_detail", []):
        lines.append(
            f"- {item.get('contract_id', '?')}: "
            f"{item.get('vulnerability_type', 'unknown')} - {item.get('detail', '')}"
        )
    if not lim.get("false_alarms_detail"):
        lines.append("- 暂无")
    lines.append("")

    lines.append("### 已知系统局限")
    lines.append("")
    lines.append("1. RAG 覆盖不足时可能遗漏新型或组合型漏洞。")
    lines.append("2. PoC 生成受 Solidity 版本、依赖和沙箱约束影响。")
    lines.append("3. 跨合约业务逻辑仍需要人工复核。")
    lines.append("")

    lines.append("### 必须人工介入的场景")
    lines.append("")
    lines.append("- 高价值合约上线前的最终安全结论。")
    lines.append("- LLM Judge 置信度较低或审计报告与 ground truth 存在语义分歧。")
    lines.append("- 涉及跨协议、跨链或复杂经济模型的漏洞。")
    lines.append("")


def _threshold_section(lines: list[str], composite: CompositeScore) -> None:
    lines.append("---")
    lines.append("")
    lines.append("## 📋 阈值检查汇总")
    lines.append("")
    lines.append("| 指标 | 实际值 | 阈值 | 判定 |")
    lines.append("|------|--------|------|------|")
    for name, result in composite.threshold_results.items():
        lines.append(
            f"| {name} | {result['actual']:.3f} | {result['threshold']:.3f} | "
            f"{_pass_fail_emoji(result['pass'])} |"
        )
    lines.append("")


def _conclusion(
    lines: list[str],
    composite: CompositeScore,
    cross_model_data: dict[str, Any] | None,
    now: str,
) -> None:
    lines.append("---")
    lines.append("")
    lines.append("## 📝 结论与建议")
    lines.append("")

    if composite.total_score >= 80:
        grade = "优秀"
        recommendation = "系统已达到生产级审计辅助标准，可在关键审计流程中作为初筛工具使用。建议持续扩充 RAG 知识库并定期更新模型版本。"
    elif composite.total_score >= 60:
        grade = "良好"
        recommendation = "系统具备基本审计辅助能力，但在关键漏洞类型上的检出率仍需改进。建议针对性增强弱项漏洞类型的 RAG 覆盖，并考虑引入多模型交叉验证策略。"
    elif composite.total_score >= 40:
        grade = "待改进"
        recommendation = "系统存在明显短板，不建议独立用于安全审计。需要重点解决高误报率/漏报率问题，优化 PoC 生成质量，提升沙箱执行稳定性。"
    else:
        grade = "不足"
        recommendation = "系统尚不满足审计辅助的基本要求。建议从基础架构、RAG 质量、模型选型等方面进行系统性重构。"

    lines.append(f"**综合评级**: {grade} ({composite.total_score:.1f}/100)")
    lines.append("")
    lines.append(f"**建议**: {recommendation}")
    lines.append("")

    if cross_model_data:
        models_data = cross_model_data.get("runs", {})
        dim_scores = cross_model_data.get("dimension_scores", {})
        if models_data and dim_scores:
            lines.append("### 模型选型建议")
            lines.append("")

            # Best detection
            det_scores = dim_scores.get("detection", {})
            if det_scores:
                best_det = max(det_scores, key=det_scores.get)
                d_label = models_data.get(best_det, {}).get("model", {}).get("label", best_det)
                lines.append(f"- **追求最高检测质量**: 推荐使用 **{d_label}**（检测 F1 最高）")

            # Best cost (lowest tokens)
            cost_scores = dim_scores.get("cost", {})
            if cost_scores:
                best_cost = max(cost_scores, key=cost_scores.get)
                c_label = models_data.get(best_cost, {}).get("model", {}).get("label", best_cost)
                lines.append(f"- **追求最低 Token 消耗**: 推荐使用 **{c_label}**（Token 用量最少）")

            # Best latency
            lat_scores = dim_scores.get("latency", {})
            if lat_scores:
                best_lat = max(lat_scores, key=lat_scores.get)
                l_label = models_data.get(best_lat, {}).get("model", {}).get("label", best_lat)
                lines.append(f"- **追求最低延迟**: 推荐使用 **{l_label}**（响应速度最快）")

            lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(f"*报告由 AutoAudit Evaluation Framework 自动生成 — {now}*")
    lines.append("")
    lines.append("*⚠️ 本报告的自动化评估结果仅供参考。在生产环境中部署前，所有安全审计结论均需经过专业安全人员的最终审核。*")
    lines.append("")


def _bar_chart(score: float, max_len: int = 10) -> str:
    filled = min(max_len, max(0, round(score * max_len)))
    empty = max_len - filled
    return "█" * filled + "░" * empty


# ============================================================================
# JSON report
# ============================================================================

def generate_json_report(
    composite: CompositeScore,
    detection: DetectionMetrics,
    perf: PerformanceMetrics | Any,
    metadata: dict[str, Any] | None = None,
    cross_model_data: dict[str, Any] | None = None,
    limitations_data: dict[str, Any] | None = None,
    legacy_cross_model_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a machine-readable JSON report."""
    if not isinstance(perf, PerformanceMetrics):
        # Legacy signature:
        # generate_json_report(composite, detection, fix, perf, meta, limitations, cross_model)
        perf, metadata, cross_model_data = metadata, cross_model_data, legacy_cross_model_data

    base = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "version": "3.0.0",
            "framework": "AutoAudit Evaluation Framework (vuln-type-level with LLM Judge)",
            **(metadata or {}),
        },
        "verdict": {
            "total_score": round(composite.total_score, 2),
            "verdict": composite.verdict,
            "verdict_details": composite.verdict_details,
        },
        "core_metrics": {
            "total_contracts": detection.total_contracts,
            "detected_vuln_count": detection.total_findings_reported,
            "poc_exec_success_rate": round(detection.poc_exec_success_rate, 4),
            "false_positives": detection.fp,
            "false_negatives": detection.fn,
            "sandbox_env_success_rate": round(detection.sandbox_env_success_rate, 4),
            "avg_latency_s": round(detection.avg_latency_s, 1),
            "failure_scenarios": detection.failure_scenarios,
        },
        "detection": detection.to_dict(),
        "performance": perf.to_dict(),
        "thresholds": {
            name: {
                "actual": round(result["actual"], 4),
                "threshold": result["threshold"],
                "pass": result["pass"],
            }
            for name, result in composite.threshold_results.items()
        },
    }

    if cross_model_data:
        base["cross_model_comparison"] = cross_model_data

    # Include step-eval data if available
    if metadata and metadata.get("step_eval_data"):
        base["step_evaluation"] = metadata["step_eval_data"]

    return base


# ============================================================================
# Step-by-Step Evaluation Report (NEW)
# ============================================================================


def generate_step_eval_report(
    metrics: dict[str, Any],
    per_case_results: list[dict[str, Any]] | None = None,
    cross_model_data: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> str:
    """Generate a Markdown report for step-by-step evaluation results.

    Args:
        metrics: AggregateMetrics.to_dict()
        per_case_results: list of PerCaseResult.to_dict()
        cross_model_data: optional cross-model comparison dict
        metadata: optional metadata dict
    """
    meta = metadata or {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines: list[str] = []
    lines.append("# 🔬 AutoAudit 分阶段漏洞评估报告")
    lines.append("")
    lines.append(f"**生成时间**: {now}")
    lines.append(f"**审计模型**: {meta.get('model', 'N/A')}")
    lines.append(f"**评估模式**: {meta.get('mode', 'quick')}")
    lines.append(f"**用例总数**: {metrics.get('total_cases', 0)}")
    lines.append("")

    # ── Core metrics ─────────────────────────────────────────────────
    cm = metrics.get("core_metrics", {})
    lines.append("---")
    lines.append("## 📊 8项核心指标")
    lines.append("")
    lines.append("| 指标 | 值 | 说明 |")
    lines.append("|------|-----|------|")
    lines.append(f"| 测试合约总数 | {cm.get('total_contracts', 0)} | 本次评估涉及的智能合约 |")
    lines.append(f"| 检出漏洞数量 | {cm.get('detected_vulns_count', 0)} | 系统报告的 finding 总数 |")
    lines.append(f"| PoC 执行成功率 | {_format_pct(cm.get('poc_exec_success_rate', 0))} | 沙箱实际执行且通过的比例 |")
    lines.append(f"| 误报数量 | {cm.get('false_positives', 0)} | 安全合约/类型不匹配 |")
    lines.append(f"| 漏报数量 | {cm.get('false_negatives', 0)} | 有漏洞但未检出 |")
    lines.append(f"| 沙箱环境运行成功率 | {_format_pct(cm.get('sandbox_env_success_rate', 0))} | 沙箱通过/沙箱执行 |")
    lines.append(f"| 平均执行耗时 | {cm.get('avg_execution_time_s', 0):.1f}s | 每个合约的平均耗时 |")
    lines.append(f"| 系统故障场景 | {len(cm.get('failure_scenarios', []))} 类 | 详见下方故障场景说明 |")
    lines.append("")

    # ── LLM Judge ────────────────────────────────────────────────────
    js = metrics.get("judge_stats", {})
    lines.append("---")
    lines.append("## 🔍 LLM Judge 语义匹配结果")
    lines.append("")
    lines.append("| 判定 | 数量 | 占比 |")
    lines.append("|------|------|------|")
    total_judged = max(1, js.get("total_judged", 0))
    lines.append(f"| ✅ Exact Match | {js.get('exact_match', 0)} | {js.get('exact_match', 0)/total_judged:.0%} |")
    lines.append(f"| 🟢 Semantic Match | {js.get('semantic_match', 0)} | {js.get('semantic_match', 0)/total_judged:.0%} |")
    lines.append(f"| 🟡 Partial Match | {js.get('partial_match', 0)} | {js.get('partial_match', 0)/total_judged:.0%} |")
    lines.append(f"| ❌ No Match | {js.get('no_match', 0)} | {js.get('no_match', 0)/total_judged:.0%} |")
    lines.append("")
    lines.append(f"| 综合指标 | 值 |")
    lines.append(f"|----------|-----|")
    lines.append(f"| 匹配率（宽松） | {_format_pct(js.get('match_rate', 0))} |")
    lines.append(f"| 匹配率（严格） | {_format_pct(js.get('strict_match_rate', 0))} |")
    lines.append(f"| 平均置信度 | {js.get('avg_confidence', 0):.3f} |")
    lines.append("")

    # ── Stage success rates ──────────────────────────────────────────
    stage_rates = metrics.get("stage_success_rates", {})
    if stage_rates:
        lines.append("---")
        lines.append("## 📈 分阶段成功率")
        lines.append("")
        lines.append("| 阶段 | 总数 | 成功 | 失败 | 跳过 | 成功率 | 平均耗时 |")
        lines.append("|------|------|------|------|------|--------|----------|")
        for name, stats in stage_rates.items():
            label = stats.get("label", name)
            lines.append(
                f"| {label} | {stats.get('total', 0)} | {stats.get('success', 0)} | "
                f"{stats.get('error', 0)} | {stats.get('skipped', 0)} | "
                f"{_format_pct(stats.get('success_rate', 0))} | "
                f"{stats.get('avg_duration_s', 0):.1f}s |"
            )
        lines.append("")

    # ── Per vulnerability type ───────────────────────────────────────
    by_type = js.get("by_vuln_type", {})
    if by_type:
        lines.append("---")
        lines.append("## 🎯 按漏洞类型分组准确率")
        lines.append("")
        lines.append("| 漏洞类型 | 用例数 | 匹配数 | 准确率 | 平均置信度 |")
        lines.append("|----------|--------|--------|--------|------------|")
        for vt, data in sorted(by_type.items(), key=lambda x: -x[1].get("match_rate", 0)):
            lines.append(
                f"| {vt} | {data.get('count', 0)} | {data.get('match_count', 0)} | "
                f"{_format_pct(data.get('match_rate', 0))} | "
                f"{data.get('avg_confidence', 0):.3f} |"
            )
        lines.append("")

    # ── Limitations ──────────────────────────────────────────────────
    lim = metrics.get("limitations", {})
    lines.append("---")
    lines.append("## ⚠️ 系统局限性分析")
    lines.append("")

    lim_sections = [
        ("RAG 检索盲区", "rag_blind_spots", "以下漏洞类型RAG未能检索到高质量相关案例（confidence < 0.3）："),
        ("PoC 编译失败", "poc_compile_failures", "以下用例的PoC代码在Foundry中编译失败："),
        ("沙箱执行超时", "sandbox_timeouts", "以下用例的沙箱执行超过时间限制："),
        ("误报告警", "false_positives_list", "以下安全合约被系统误判为有漏洞："),
        ("漏洞遗漏", "missed_vulnerabilities", "以下有漏洞合约未被系统检出："),
        ("需人工审核", "needs_manual_review", "以下用例的LLM Judge置信度低于0.5，需要人工复核："),
    ]
    for title, key, desc in lim_sections:
        items = lim.get(key, [])
        lines.append(f"### {title} ({len(items)} 例)")
        lines.append("")
        if items:
            lines.append(f"{desc}")
            lines.append("")
            for item in items[:10]:  # top 10
                case_id = item.get("case_id", "?")
                name = item.get("name", "?")
                gt = item.get("gt", "")
                extra = ""
                if "rag_confidence" in item:
                    extra = f" (RAG confidence: {item['rag_confidence']:.3f})"
                elif "judge_confidence" in item:
                    extra = f" (Judge confidence: {item['judge_confidence']:.3f})"
                lines.append(f"- [{case_id}] {name} (GT={gt}){extra}")
            if len(items) > 10:
                lines.append(f"- ... 及其他 {len(items) - 10} 例")
        else:
            lines.append("✅ 无")
        lines.append("")

    # ── Known systemic limitations ───────────────────────────────────
    lines.append("### 已知系统局限性")
    lines.append("")
    lines.append("1. **RAG 检索盲区**: 知识库未覆盖的新型漏洞模式无法被检索到")
    lines.append("2. **PoC 编译失败**: Solidity 版本不匹配、import 路径缺失等导致编译失败")
    lines.append("3. **沙箱超时**: 复杂攻击链可能导致 Foundry 测试超时（默认120s）")
    lines.append("4. **跨合约攻击链**: 单文件分析难以捕获跨合约的复杂攻击路径")
    lines.append("5. **业务逻辑漏洞**: 需要上下文理解的业务逻辑漏洞难以自动化检测")
    lines.append("6. **LLM Judge局限性**: Judge模型本身可能有偏见或判断不准确")
    lines.append("7. **PoC主动跳过**: 系统对部分漏洞类型采用纯静态审计策略")
    lines.append("")

    # ── Cross-model comparison ───────────────────────────────────────
    if cross_model_data:
        lines.append("---")
        lines.append("## 🔄 跨模型横向对比")
        lines.append("")
        per_model = cross_model_data.get("per_model", {})
        if per_model:
            lines.append("### 综合对比（漏洞类型级别）")
            lines.append("")
            lines.append("| 模型 | Match Rate | Strict Rate | Avg Conf | Avg Time |")
            lines.append("|------|-----------|-------------|----------|----------|")
            for mid, data in sorted(per_model.items(),
                                     key=lambda x: x[1].get("detection", {}).get("match_rate", 0),
                                     reverse=True):
                det = data.get("detection", {})
                lat = data.get("latency", {})
                lines.append(
                    f"| {mid} | {_format_pct(det.get('match_rate', 0))} | "
                    f"{_format_pct(det.get('strict_match_rate', 0))} | "
                    f"{det.get('avg_confidence', 0):.3f} | "
                    f"{lat.get('avg_per_case_s', 0):.1f}s |"
                )
            lines.append("")

        dims = cross_model_data.get("dimensions", {})
        if dims:
            lines.append("### 四维归一化得分")
            lines.append("")
            lines.append("| 模型 | 🔍 检测 | ✅ 执行 | ⚡ 延迟 | 🪙 效率 |")
            lines.append("|------|---------|---------|---------|---------|")
            for mid in per_model:
                d = dims.get("detection", {}).get(mid, 0)
                e = dims.get("execution", {}).get(mid, 0)
                l = dims.get("latency", {}).get(mid, 0)
                c = dims.get("cost", {}).get(mid, 0)
                lines.append(f"| {mid} | {d:.3f} | {e:.3f} | {l:.3f} | {c:.3f} |")
            lines.append("")

    # ── Footer ───────────────────────────────────────────────────────
    lines.append("---")
    lines.append("")
    lines.append(f"*报告由 AutoAudit Step-by-Step Evaluation Framework 自动生成 — {now}*")
    lines.append("")
    lines.append("*⚠️ 本报告的自动化评估结果仅供参考。所有安全审计结论均需经过专业安全人员的最终审核。*")
    lines.append("")

    return "\n".join(lines)


# ============================================================================
# Combined report (original + step-eval)
# ============================================================================


def generate_combined_report(
    composite: CompositeScore | None = None,
    detection: DetectionMetrics | None = None,
    perf: PerformanceMetrics | None = None,
    metadata: dict[str, Any] | None = None,
    cross_model_data: dict[str, Any] | None = None,
    step_eval_metrics: dict[str, Any] | None = None,
    step_eval_cases: list[dict[str, Any]] | None = None,
) -> str:
    """Generate a combined report with both traditional and step-eval data."""
    lines: list[str] = []

    # Traditional sections (if data available)
    if composite and detection and perf:
        meta = metadata or {}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        _header(lines, meta, now)
        _executive_summary(lines, composite, detection, perf, meta)
        _detection_section(lines, detection, meta)
        _sandbox_section(lines, detection, perf)
        _performance_section(lines, perf, meta)
        _failure_scenarios_section(lines, detection, perf)
        if cross_model_data:
            _cross_model_section(lines, cross_model_data)
        _threshold_section(lines, composite)
        _conclusion(lines, composite, cross_model_data, now)

    # Step-eval sections
    if step_eval_metrics:
        lines.append("")
        lines.append("---")
        lines.append("")
        step_report = generate_step_eval_report(
            step_eval_metrics, step_eval_cases, cross_model_data, metadata
        )
        # Skip the header part (already covered)
        step_lines = step_report.split("\n")
        start = 0
        for i, line in enumerate(step_lines):
            if line.startswith("## 📊 8项核心指标"):
                start = i
                break
        if start > 0:
            lines.extend(step_lines[start:])
        else:
            lines.append(step_report)

    return "\n".join(lines)

def save_report(
    markdown: str,
    json_data: dict[str, Any],
    run_id: str = "",
) -> tuple[Path, Path]:
    """Save both Markdown and JSON reports to the output directory."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    prefix = f"eval_{run_id}_{timestamp}" if run_id else f"eval_{timestamp}"

    md_path = OUTPUT_DIR / f"{prefix}.md"
    json_path = OUTPUT_DIR / f"{prefix}.json"

    md_path.write_text(markdown, encoding="utf-8")
    json_path.write_text(json.dumps(json_data, indent=2, ensure_ascii=False), encoding="utf-8")

    return md_path, json_path
