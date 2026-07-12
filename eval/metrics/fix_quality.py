"""
Fix quality metrics — evaluates how well the agent fixes vulnerabilities.

Key metrics:
    - Fix Rate (修正率): % of contracts where vuln was eliminated
    - Fix Correctness: % of fixes that pass re-audit + sandbox + static analysis
    - Regression Rate: % of fixes that introduce new issues
    - First-Pass Rate: % of fixes that succeed on first attempt
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.runner.fix_runner import FixResult
from eval.runner.sandbox_verifier import SandboxVerifyResult
from eval.runner.static_verifier import StaticVerifyResult


@dataclass
class FixQualityMetrics:
    """Aggregated fix quality metrics."""

    total_fix_attempts: int = 0

    # Fix basic outcomes
    fix_succeeded: int = 0        # Fix job status = succeeded
    fix_failed: int = 0           # Fix job status = failed/cancelled/timeout
    fix_has_output: int = 0      # Fix produced a changed contract

    # Fix Rate: vuln eliminated
    fix_rate: float = 0.0          # fix_has_output / total_fix_attempts (basic)
    fix_rate_strict: float = 0.0   # sandbox_verified / total_fix_attempts (strict)

    # Fix Correctness (verified by re-audit)
    re_audit_passed: int = 0
    fix_correctness: float = 0.0   # re_audit_passed / fix_has_output

    # Sandbox verification
    sandbox_verified: int = 0      # Exploit fails + functionality passes
    sandbox_fix_correctness: float = 0.0

    # Static analysis
    static_regressions: int = 0    # Fix introduced new static warnings/errors
    regression_rate: float = 0.0   # static_regressions / fix_has_output

    # First-pass
    first_pass_count: int = 0
    first_pass_rate: float = 0.0

    # Average fix patch size (lines changed)
    avg_patch_lines: float = 0.0

    # Per vulnerability type
    by_vuln_type: dict[str, dict[str, float]] = field(default_factory=dict)

    def compute(self) -> None:
        if self.total_fix_attempts > 0:
            self.fix_rate = self.fix_has_output / self.total_fix_attempts
            self.fix_rate_strict = self.sandbox_verified / self.total_fix_attempts

        if self.fix_has_output > 0:
            self.fix_correctness = self.re_audit_passed / self.fix_has_output
            self.sandbox_fix_correctness = self.sandbox_verified / self.fix_has_output
            self.regression_rate = self.static_regressions / self.fix_has_output

        if self.total_fix_attempts > 0:
            self.first_pass_rate = self.first_pass_count / self.total_fix_attempts

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_fix_attempts": self.total_fix_attempts,
            "fix_succeeded": self.fix_succeeded,
            "fix_failed": self.fix_failed,
            "fix_has_output": self.fix_has_output,
            "fix_rate": round(self.fix_rate, 4),
            "fix_rate_strict": round(self.fix_rate_strict, 4),
            "re_audit_passed": self.re_audit_passed,
            "fix_correctness": round(self.fix_correctness, 4),
            "sandbox_verified": self.sandbox_verified,
            "sandbox_fix_correctness": round(self.sandbox_fix_correctness, 4),
            "static_regressions": self.static_regressions,
            "regression_rate": round(self.regression_rate, 4),
            "first_pass_count": self.first_pass_count,
            "first_pass_rate": round(self.first_pass_rate, 4),
            "avg_patch_lines": round(self.avg_patch_lines, 1),
            "by_vuln_type": {
                k: {kk: round(vv, 4) for kk, vv in v.items()}
                for k, v in self.by_vuln_type.items()
            },
        }


def compute_fix_metrics(
    fix_results: list[FixResult],
    sandbox_results: dict[str, SandboxVerifyResult] | None = None,
    static_results: dict[str, StaticVerifyResult] | None = None,
) -> FixQualityMetrics:
    """Compute fix quality metrics from fix run results."""
    m = FixQualityMetrics()
    m.total_fix_attempts = len(fix_results)

    sandbox_results = sandbox_results or {}
    static_results = static_results or {}

    total_patch_lines = 0
    patch_line_count = 0

    for r in fix_results:
        if r.success:
            m.fix_succeeded += 1
            if r.has_fix:
                m.fix_has_output += 1
                if r.re_audit_passed:
                    m.re_audit_passed += 1

                # Patch line count
                if r.fix_patch:
                    lines = len([l for l in r.fix_patch.split("\n") if l.strip()])
                    total_patch_lines += lines
                    patch_line_count += 1

        elif r.status in ("failed", "cancelled", "timeout"):
            m.fix_failed += 1

        # Sandbox verification
        sb = sandbox_results.get(r.contract_id)
        if sb and sb.fix_verified:
            m.sandbox_verified += 1

        # Static analysis
        st = static_results.get(r.contract_id)
        if st and st.regression_detected:
            m.static_regressions += 1

        # First pass: job succeeded on first try (no needs_review or re-fix)
        if r.success and r.status != "needs_review":
            m.first_pass_count += 1

    if patch_line_count > 0:
        m.avg_patch_lines = total_patch_lines / patch_line_count

    m.compute()
    return m
