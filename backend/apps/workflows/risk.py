from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from apps.guardrails.rules import RuleEngine

LOW_THRESHOLD = 30
MEDIUM_THRESHOLD = 60
HIGH_THRESHOLD = 80


@dataclass(frozen=True)
class RiskSignal:
    name: str
    weight: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "weight": self.weight, "reason": self.reason}


@dataclass(frozen=True)
class RiskProfile:
    score: int
    level: str
    signals: list[RiskSignal] = field(default_factory=list)
    guardrail_score: int = 0
    guardrail_action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "level": self.level,
            "signals": [signal.to_dict() for signal in self.signals],
            "guardrail_score": self.guardrail_score,
            "guardrail_action": self.guardrail_action,
        }


class RiskProfiler:
    """Hard-coded risk scoring for the first adaptive workflow version."""

    def __init__(self, *, rule_engine: RuleEngine | None = None) -> None:
        self.rule_engine = rule_engine or RuleEngine()

    def profile(
        self,
        *,
        intent: str,
        prompt: str = "",
        contract_source: str = "",
        vuln_report: dict[str, Any] | None = None,
        guardrail_result: Any = None,
        audit_gate: Any = None,
        fix_attempts: int = 0,
        debate_summary: dict[str, Any] | None = None,
    ) -> RiskProfile:
        signals: list[RiskSignal] = []
        text = " ".join([prompt or "", contract_source or ""])

        guardrail_score = int(getattr(guardrail_result, "risk_score", 0) or 0)
        guardrail_action = str(getattr(guardrail_result, "action", "") or "")
        if guardrail_score == 0 and text.strip():
            scan = self.rule_engine.scan(text)
            guardrail_score = scan.risk_score
        if guardrail_score >= 70:
            signals.append(RiskSignal("prompt_guardrail_high", 25, "Prompt guardrail score is high."))
        elif guardrail_score >= 30:
            signals.append(RiskSignal("prompt_guardrail_medium", 10, "Prompt guardrail score is in the gray zone."))

        code = (contract_source or "").lower()
        if len(code) > 12000:
            signals.append(RiskSignal("large_contract", 12, "Contract source is large enough to increase review complexity."))
        elif len(code) > 5000:
            signals.append(RiskSignal("medium_contract", 6, "Contract source has moderate size."))

        keyword_weights = {
            "delegatecall": 20,
            "tx.origin": 15,
            "selfdestruct": 15,
            "assembly": 10,
            "call{value": 12,
            ".call.value": 12,
            "upgradeable": 12,
            "proxy": 10,
            "permit": 8,
            "transferfrom": 8,
            "payable": 8,
            "withdraw": 8,
            "mint": 8,
            "burn": 6,
        }
        for keyword, weight in keyword_weights.items():
            if keyword in code:
                signals.append(RiskSignal(f"keyword:{keyword}", weight, f"Source contains `{keyword}`."))

        report = vuln_report or {}
        severity = str(report.get("severity") or report.get("risk") or report.get("risk_level") or "").lower()
        if severity in ("critical", "high"):
            signals.append(RiskSignal("vuln_report_high", 30, "Vulnerability report marks a high or critical issue."))
        elif severity == "medium":
            signals.append(RiskSignal("vuln_report_medium", 15, "Vulnerability report marks a medium issue."))

        findings = report.get("findings") or report.get("confirmed_findings") or []
        if isinstance(findings, list):
            high_count = sum(
                1
                for item in findings
                if isinstance(item, dict)
                and str(item.get("severity") or item.get("risk") or "").lower() in ("critical", "high")
            )
            medium_count = sum(
                1
                for item in findings
                if isinstance(item, dict)
                and str(item.get("severity") or item.get("risk") or "").lower() == "medium"
            )
            if high_count:
                signals.append(RiskSignal("high_findings", 30, f"{high_count} high-risk finding(s) are present."))
            if medium_count >= 3:
                signals.append(RiskSignal("medium_findings", 15, f"{medium_count} medium-risk findings are present."))

        if audit_gate is not None:
            gate_status = str(getattr(audit_gate, "status", "") or "")
            gate_risk = str(getattr(audit_gate, "risk_level", "") or "").lower()
            if gate_status == "failed":
                signals.append(RiskSignal("audit_gate_failed", 35, "Audit gate failed."))
            elif gate_status == "needs_review":
                signals.append(RiskSignal("audit_gate_needs_review", 20, "Audit gate needs review."))
            if gate_risk in ("critical", "high"):
                signals.append(RiskSignal("audit_gate_high_risk", 25, "Audit gate risk level is high or critical."))
            elif gate_risk == "medium":
                signals.append(RiskSignal("audit_gate_medium_risk", 10, "Audit gate risk level is medium."))

        if fix_attempts >= 2:
            signals.append(RiskSignal("fix_attempt_limit", 15, "Multiple fix attempts have already been used."))
        elif fix_attempts == 1:
            signals.append(RiskSignal("fix_attempt_used", 5, "One fix attempt has already been used."))

        judge = (debate_summary or {}).get("judge") if isinstance(debate_summary, dict) else None
        if isinstance(judge, dict):
            confidence = _as_float(judge.get("confidence"))
            verdict = str(judge.get("verdict") or "").lower()
            if "confirmed" in verdict or "unsafe" in verdict:
                signals.append(RiskSignal("debate_confirmed_risk", 30, "Debate judge confirmed the risk."))
            elif confidence is not None and confidence < 0.65:
                signals.append(RiskSignal("debate_low_confidence", 15, "Debate judge confidence is low."))

        if intent == "generation" and not contract_source:
            signals.append(RiskSignal("generation_unknown_output", 8, "Generated contract has not been produced yet."))
        if intent == "fix" and report:
            signals.append(RiskSignal("fix_from_vulnerability", 10, "Workflow starts from a vulnerability report."))

        score = min(100, sum(signal.weight for signal in signals))
        return RiskProfile(
            score=score,
            level=risk_level_for_score(score),
            signals=signals,
            guardrail_score=guardrail_score,
            guardrail_action=guardrail_action,
        )


def risk_level_for_score(score: int) -> str:
    value = max(0, min(100, int(score or 0)))
    if value >= HIGH_THRESHOLD:
        return "critical"
    if value >= MEDIUM_THRESHOLD:
        return "high"
    if value >= LOW_THRESHOLD:
        return "medium"
    return "low"


def _as_float(value: Any) -> float | None:
    try:
        if value is None or value == "":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None

