from __future__ import annotations

from dataclasses import dataclass
from typing import Any

MAX_FIX_ATTEMPTS = 2
DEBATE_CONFIDENCE_THRESHOLD = 0.65


@dataclass(frozen=True)
class PlanDecision:
    next_step: str
    reason: str
    final_decision: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "next_step": self.next_step,
            "reason": self.reason,
            "final_decision": self.final_decision,
        }


class WorkflowPlanner:
    """Small deterministic planner for adaptive audit/generation/fix workflows."""

    def initial_audit_mode(self, risk_level: str, requested_mode: str = "auto") -> str:
        mode = (requested_mode or "auto").strip().lower()
        if mode in ("quick", "deep"):
            return mode
        return "deep" if risk_level in ("high", "critical") else "quick"

    def after_audit_gate(
        self,
        *,
        intent: str,
        gate_status: str,
        risk_level: str,
        fix_attempts: int = 0,
        allow_debate: bool = True,
        confidence: float | None = None,
    ) -> PlanDecision:
        status = (gate_status or "").lower()
        level = (risk_level or "").lower()

        if status == "passed":
            decision = "passed_with_warnings" if level == "medium" else "passed"
            return PlanDecision("finalize", f"Audit gate passed with {level or 'unknown'} risk.", decision)

        if self.should_trigger_debate(
            gate_status=status,
            risk_level=level,
            confidence=confidence,
            allow_debate=allow_debate,
        ):
            return PlanDecision("debate", "High-risk or uncertain audit gate should be resolved by Debate Room.")

        if status in ("failed", "needs_review") and intent in ("generation", "full_review"):
            if fix_attempts < MAX_FIX_ATTEMPTS:
                return PlanDecision("fix", "Audit gate did not pass and the generated contract can enter the fix loop.")
            return PlanDecision("finalize", "Maximum fix attempts reached.", "needs_review")

        if status in ("failed", "needs_review") and intent == "fix":
            if fix_attempts < MAX_FIX_ATTEMPTS:
                return PlanDecision("fix", "Post-fix audit gate still did not pass; another fix attempt is available.")
            return PlanDecision("finalize", "Post-fix audit gate still did not pass after retries.", "needs_review")

        return PlanDecision("finalize", "Audit gate could not produce a passing decision.", "needs_review")

    def after_debate(self, *, debate_summary: dict[str, Any], fix_attempts: int = 0) -> PlanDecision:
        judge = debate_summary.get("judge") if isinstance(debate_summary, dict) else {}
        if not isinstance(judge, dict):
            return PlanDecision("finalize", "Debate did not produce a structured judge result.", "needs_review")

        verdict = str(judge.get("verdict") or judge.get("decision") or "").lower()
        required_action = str(judge.get("required_action") or judge.get("action") or "").lower()

        if required_action == "fix" or "confirmed" in verdict or "unsafe" in verdict:
            if fix_attempts < MAX_FIX_ATTEMPTS:
                return PlanDecision("fix", "Debate judge requires a fix.")
            return PlanDecision("finalize", "Debate judge requires a fix but retry budget is exhausted.", "needs_review")

        if required_action in ("review", "human_review", "manual_review") or "uncertain" in verdict:
            return PlanDecision("finalize", "Debate judge left the issue unresolved.", "needs_review")

        if required_action in ("accept", "pass", "none") or "safe" in verdict or "not_vulnerable" in verdict:
            return PlanDecision("finalize", "Debate judge accepted the result with no blocking action.", "passed_with_warnings")

        return PlanDecision("finalize", "Debate judge result is ambiguous.", "needs_review")

    def should_trigger_debate(
        self,
        *,
        gate_status: str,
        risk_level: str,
        confidence: float | None,
        allow_debate: bool,
    ) -> bool:
        if not allow_debate:
            return False
        if gate_status not in ("failed", "needs_review"):
            return False
        if risk_level in ("high", "critical"):
            return True
        return confidence is not None and confidence < DEBATE_CONFIDENCE_THRESHOLD

