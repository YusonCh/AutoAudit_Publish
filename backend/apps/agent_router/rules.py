from __future__ import annotations

import re

from .models import AgentDispatch


AUDIT_KEYWORDS = (
    "audit",
    "check",
    "detect",
    "vulnerability",
    "security",
    "risk",
    "issues",
    "poc",
    "verify vulnerability",
    "audit",
    "vulnerability",
    "security",
    "exploit",
    "reentrancy",
    "access control",
    "oracle",
    "flash loan",
)
GENERATION_KEYWORDS = (
    "generate",
    "create",
    "implement",
    "write",
    "develop",
    "build",
    "create",
    "generate",
    "implement",
    "write contract",
    "erc20",
    "nft",
    "staking",
    "token",
)
FIX_KEYWORDS = (
    "fix",
    "patch",
    "correct",
    "fix vulnerability",
    "fix",
    "patch",
    "resolve",
    "mitigate",
)
CHAT_KEYWORDS = (
    "explain",
    "summarize",
    "why",
    "compare",
    "meaning",
    "logs",
    "explain",
    "summarize",
    "compare",
)
DEEP_KEYWORDS = ("verify", "poc", "exploit", "run test", "deep", "sandbox", "sandbox")
QUICK_KEYWORDS = ("quick", "quick", "preview", "simple review", "preliminary")


def normalize_text(value: str | None) -> str:
    return (value or "").strip()


def looks_like_solidity(source: str | None) -> bool:
    src = normalize_text(source).lower()
    if not src:
        return False
    patterns = (
        r"pragma\s+solidity",
        r"\bcontract\s+\w+",
        r"\binterface\s+\w+",
        r"\blibrary\s+\w+",
        r"\bfunction\s+\w+",
        r"\bmapping\s*\(",
    )
    return any(re.search(pattern, src) for pattern in patterns)


def detect_rule_intent(instruction: str, *, has_contract: bool = False) -> str:
    text = normalize_text(instruction).lower()
    if any(keyword in text for keyword in FIX_KEYWORDS):
        return "fix"
    if any(keyword in text for keyword in AUDIT_KEYWORDS):
        return "audit"
    if any(keyword in text for keyword in GENERATION_KEYWORDS):
        return "generation"
    if any(keyword in text for keyword in CHAT_KEYWORDS):
        return "chat"
    if has_contract:
        return "audit"
    return "unknown"


def workflow_for_intent(intent: str) -> str:
    return {
        "audit": AgentDispatch.Workflow.AUDIT,
        "generation": AgentDispatch.Workflow.GENERATION,
        "fix": AgentDispatch.Workflow.FIX,
        "chat": AgentDispatch.Workflow.CHAT,
    }.get(intent, "")


def infer_audit_mode(instruction: str, preferred_mode: str | None = None) -> str:
    preferred = normalize_text(preferred_mode).lower()
    if preferred in ("quick", "deep"):
        return preferred
    text = normalize_text(instruction).lower()
    if any(keyword in text for keyword in QUICK_KEYWORDS):
        return "quick"
    if any(keyword in text for keyword in DEEP_KEYWORDS):
        return "deep"
    return "deep"


def explicit_vuln_in_instruction(instruction: str) -> bool:
    text = normalize_text(instruction).lower()
    vulnerability_terms = (
        "reentrancy",
        "access control",
        "oracle",
        "flash loan",
        "integer",
        "overflow",
        "reentrancy",
        "access control",
        "oracle",
        "flash loan",
        "overflow",
        "underflow",
        "withdraw",
    )
    return any(term in text for term in vulnerability_terms)


def inferred_vuln_report(instruction: str) -> dict:
    if not explicit_vuln_in_instruction(instruction):
        return {}
    return {
        "source": "instruction",
        "description": normalize_text(instruction),
    }


def summarize_input(contract_source: str = "", requirements_text: str = "") -> str:
    if looks_like_solidity(contract_source):
        match = re.search(r"\bcontract\s+(\w+)", contract_source)
        name = match.group(1) if match else "Solidity contract"
        return f"Contract: {name}"[:255]
    text = normalize_text(requirements_text)
    if text:
        return text[:255]
    return ""

