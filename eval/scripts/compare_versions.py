#!/usr/bin/env python3
"""
A/B comparison tool — compares two evaluation run results side by side.

Useful for:
    - Comparing agent versions (before/after a code change)
    - Comparing configurations (quick vs deep mode)
    - Comparing LLM models or prompts

Usage:
    python scripts/compare_versions.py eval_20260612_001.json eval_20260613_001.json
    python scripts/compare_versions.py report1.json report2.json --labels "v1.0" "v1.1"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
_PROJECT_ROOT = _EVAL_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


def load_report(path: str) -> dict[str, Any]:
    """Load a JSON evaluation report."""
    p = Path(path)
    if not p.exists():
        print(f"Error: file not found: {path}")
        sys.exit(1)
    return json.loads(p.read_text(encoding="utf-8"))


def _delta(a: float, b: float) -> str:
    """Format delta between two numbers."""
    d = b - a
    if d > 0:
        return f"+{d:.4f} 📈"
    elif d < 0:
        return f"{d:.4f} 📉"
    return "0.0000 —"


def _delta_pct(a: float, b: float) -> str:
    """Format percentage delta."""
    d = (b - a) * 100
    if d > 0:
        return f"+{d:.1f}pp 📈"
    elif d < 0:
        return f"{d:.1f}pp 📉"
    return "0.0pp —"


def _winner(a: float, b: float, higher_is_better: bool = True) -> str:
    if higher_is_better:
        return "B ✅" if b > a else ("A ✅" if a > b else "tie")
    else:
        return "B ✅" if b < a else ("A ✅" if a < b else "tie")


def compare(report_a: dict, report_b: dict, labels: tuple[str, str]) -> str:
    """Generate a side-by-side comparison Markdown report."""
    la, lb = labels
    lines: list[str] = []

    lines.append(f"# AutoAudit 评估对比: {la} vs {lb}")
    lines.append("")
    lines.append(f"| 指标 | {la} | {lb} | Δ | 优胜 |")
    lines.append(f"|------|{'-'*len(la)}|{'-'*len(lb)}|------|------|")

    def row(name: str, a_val: Any, b_val: Any,
            higher_is_better: bool = True, fmt: str = ".4f") -> None:
        if isinstance(a_val, (int, float)) and isinstance(b_val, (int, float)):
            if fmt.endswith("f"):
                a_str = f"{a_val:{fmt}}"
                b_str = f"{b_val:{fmt}}"
            else:
                a_str = str(a_val)
                b_str = str(b_val)
            delta = _delta(float(a_val), float(b_val)) if "." in fmt else _delta_pct(float(a_val), float(b_val))
            w = _winner(float(a_val), float(b_val), higher_is_better)
            lines.append(f"| {name} | {a_str} | {b_str} | {delta} | {w} |")
        else:
            lines.append(f"| {name} | {a_val} | {b_val} | — | — |")

    # Overall
    a_total = report_a["verdict"]["total_score"]
    b_total = report_b["verdict"]["total_score"]
    lines.append("")
    lines.append("## 综合评分")
    lines.append("")
    row("总评分", a_total, b_total)
    row("判定", report_a["verdict"]["verdict"], report_b["verdict"]["verdict"])
    lines.append("")

    # Dimension scores
    lines.append("## 各维度得分")
    lines.append("")
    for dim in ["detection", "fix", "sandbox", "performance"]:
        a_dim = report_a["dimension_scores"].get(dim, 0)
        b_dim = report_b["dimension_scores"].get(dim, 0)
        row(dim, a_dim, b_dim)
    lines.append("")

    # Detection
    lines.append("## 检测能力")
    lines.append("")
    da = report_a["detection"]
    db = report_b["detection"]
    row("Recall", da["recall"], db["recall"])
    row("Precision", da["precision"], db["precision"])
    row("F1 Score", da["f1_score"], db["f1_score"])
    row("FPR", da["false_positive_rate"], db["false_positive_rate"], higher_is_better=False)
    lines.append("")

    # Fix quality
    lines.append("## 修复质量")
    lines.append("")
    fa = report_a["fix_quality"]
    fb = report_b["fix_quality"]
    row("修正率 (Fix Rate)", fa["fix_rate"], fb["fix_rate"])
    row("修复正确率", fa["fix_correctness"], fb["fix_correctness"])
    row("回归率", fa["regression_rate"], fb["regression_rate"], higher_is_better=False)
    row("首次通过率", fa["first_pass_rate"], fb["first_pass_rate"])
    row("沙箱验证率", fa["sandbox_fix_correctness"], fb["sandbox_fix_correctness"])
    lines.append("")

    # Performance
    lines.append("## 性能")
    lines.append("")
    pa = report_a["performance"]
    pb = report_b["performance"]
    row("审计 P95 延迟 (s)", pa["audit_latency_p95_s"], pb["audit_latency_p95_s"], higher_is_better=False)
    row("修复 P95 延迟 (s)", pa["fix_latency_p95_s"], pb["fix_latency_p95_s"], higher_is_better=False)
    row("PoC 编译率", pa["poc_compile_rate"], pb["poc_compile_rate"])
    lines.append("")

    # Threshold summary
    lines.append("## 阈值通过率")
    lines.append("")
    ta = report_a.get("thresholds", {})
    tb = report_b.get("thresholds", {})
    a_pass = sum(1 for v in ta.values() if v.get("pass"))
    b_pass = sum(1 for v in tb.values() if v.get("pass"))
    row("通过数", f"{a_pass}/{len(ta)}", f"{b_pass}/{len(tb)}")
    lines.append("")

    lines.append("---")
    lines.append(f"*{la}: {report_a['meta'].get('generated_at', 'N/A')}*")
    lines.append(f"*{lb}: {report_b['meta'].get('generated_at', 'N/A')}*")
    lines.append("")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare two AutoAudit evaluation reports"
    )
    parser.add_argument("report_a", help="Path to first JSON report")
    parser.add_argument("report_b", help="Path to second JSON report")
    parser.add_argument(
        "--labels", nargs=2, default=("A", "B"),
        help="Labels for the two reports (default: A B)",
    )
    parser.add_argument(
        "--output", "-o", type=str, default=None,
        help="Save comparison to file (default: print to stdout)",
    )
    args = parser.parse_args()

    report_a = load_report(args.report_a)
    report_b = load_report(args.report_b)

    comparison = compare(report_a, report_b, tuple(args.labels))

    if args.output:
        Path(args.output).write_text(comparison, encoding="utf-8")
        print(f"Comparison saved to {args.output}")
    else:
        print(comparison)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
