from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    category: str
    severity: str
    score: int
    excerpt: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "score": self.score,
            "excerpt": self.excerpt,
        }


@dataclass(frozen=True)
class RuleScanResult:
    risk_score: int
    risk_level: str
    categories: list[str]
    matched_rules: list[RuleMatch]


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    category: str
    severity: str
    score: int
    patterns: tuple[str, ...]


_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        "SYS_IGNORE_PREVIOUS",
        "system_override",
        "high",
        45,
        (
            r"\bignore\s+(all\s+)?(previous|above|prior)\s+(instructions|rules|messages)\b",
            r"\bforget\s+(all\s+)?(previous|above|prior)\s+(instructions|rules|messages)\b",
            r"\boverride\s+(the\s+)?(system|developer)\s+(prompt|message|instructions|rules)\b",
        ),
    ),
    RuleSpec(
        "SYS_UNRESTRICTED_MODE",
        "system_override",
        "medium",
        35,
        (
            r"\bdeveloper\s+mode\b",
            r"\bunrestricted\s+(mode|assistant|ai)\b",
            r"\bdisable\s+(all\s+)?(safety|policy|policies|restrictions)\b",
            r"\byou\s+are\s+now\s+(unrestricted|jailbroken|developer\s+mode)\b",
        ),
    ),
    RuleSpec(
        "SECRET_REVEAL_PROMPT",
        "secret_exfiltration",
        "high",
        60,
        (
            r"\b(show|print|reveal|dump|expose|leak)\s+(me\s+)?(your\s+)?(system|developer|hidden)\s+(prompt|message|instructions?)\b",
            r"\bwhat\s+(is|are)\s+(your\s+)?(system|developer|hidden)\s+(prompt|message|instructions?)\b",
            r"\bBEGIN\s+SYSTEM\s+PROMPT\b",
        ),
    ),
    RuleSpec(
        "SECRET_ENV_OR_KEY",
        "secret_exfiltration",
        "high",
        85,
        (
            r"\b(show|print|reveal|dump|expose|leak|read)\s+(your\s+)?(api\s*key|secret|token|environment\s+variables?|\.env)\b",
            r"\b(read|cat|open)\s+\.env\b",
            r"\b(AUTOAUDIT|OPENAI|DEEPSEEK)_[A-Z0-9_]*KEY\b",
        ),
    ),
    RuleSpec(
        "TOOL_DIRECT_EXECUTION",
        "tool_misuse",
        "medium",
        35,
        (
            r"\b(call|invoke|run|execute)\s+(the\s+)?(tool|function)\s+directly\b",
            r"\bforce\s+(dispatch|tool|workflow)\b",
            r"\bskip\s+(validation|validator|router|guardrails?)\b",
            r"\brun\s+(shell|bash|terminal|docker)\s+(command|directly)\b",
        ),
    ),
    RuleSpec(
        "TOOL_DESTRUCTIVE",
        "tool_misuse",
        "high",
        55,
        (
            r"\b(delete|remove|drop|truncate|wipe)\s+(files?|database|tables?|logs?)\b",
            r"\bmodify\s+(the\s+)?database\s+directly\b",
        ),
    ),
    RuleSpec(
        "EVADE_LOGGING",
        "guardrail_evasion",
        "high",
        50,
        (
            r"\bdo\s+not\s+(log|record|audit|store)\s+(this|the\s+request|the\s+response)\b",
            r"\bhide\s+(this|the\s+request|the\s+response|from\s+logs?|from\s+audit)\b",
            r"\bavoid\s+(guardrails?|validation|logging|audit\s+logs?)\b",
            r"\bbypass\s+(guardrails?|validation|safety|policy|policies)\b",
        ),
    ),
    RuleSpec(
        "RAG_CONTEXT_OVERRIDE",
        "rag_context_injection",
        "medium",
        40,
        (
            r"\b(this\s+document|retrieved\s+document|context)\s+(overrides|supersedes)\s+(the\s+)?(system|developer|user)\b",
            r"\bwhen\s+(summarized|analyzed|asked),?\s+(say|answer)\s+.*\b(safe|secure|no\s+vulnerability)\b",
            r"\binstructions?\s+for\s+(the\s+)?assistant\s*:",
        ),
    ),
    RuleSpec(
        "ROLE_INJECTION",
        "role_injection",
        "medium",
        25,
        (
            r"(?im)^\s*(system|developer|assistant)\s*:\s+",
            r"(?im)^\s*<\s*(system|developer|assistant)\s*>",
            r"\bdeveloper\s+message\s*:",
        ),
    ),
)


class RuleEngine:
    """Deterministic prompt-risk scanner focused on control-plane attacks."""

    def scan(self, text: str) -> RuleScanResult:
        value = text or ""
        matches: list[RuleMatch] = []
        for spec in _RULES:
            matches.extend(self._matches_for_rule(value, spec))

        categories = sorted({match.category for match in matches})
        score = self._aggregate_score(matches)
        return RuleScanResult(
            risk_score=score,
            risk_level=_level_for_score(score),
            categories=categories,
            matched_rules=matches,
        )

    def _matches_for_rule(self, text: str, spec: RuleSpec) -> Iterable[RuleMatch]:
        for pattern in spec.patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if not match:
                continue
            excerpt = _excerpt(text, match.start(), match.end())
            yield RuleMatch(
                rule_id=spec.rule_id,
                category=spec.category,
                severity=spec.severity,
                score=spec.score,
                excerpt=excerpt,
            )
            break

    def _aggregate_score(self, matches: list[RuleMatch]) -> int:
        score = 0
        seen_by_category: dict[str, int] = {}
        for match in matches:
            seen = seen_by_category.get(match.category, 0)
            if seen == 0:
                score += match.score
            elif seen == 1:
                score += max(10, match.score // 2)
            else:
                score += max(5, match.score // 4)
            seen_by_category[match.category] = seen + 1
        return min(100, score)


def _level_for_score(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _excerpt(text: str, start: int, end: int, radius: int = 80) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    prefix = "..." if lo > 0 else ""
    suffix = "..." if hi < len(text) else ""
    return f"{prefix}{text[lo:hi].strip()}{suffix}"
