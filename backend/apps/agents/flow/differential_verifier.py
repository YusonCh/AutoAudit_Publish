"""Differential evidence extraction for PoC validation.

Reference: this module's pre/post/delta state-observation design is inspired by
the differential verification design in the paper "SmartPoC: Generating
Executable and Validated PoCs for Smart Contract Bug Reports" (arXiv
2511.12993v3).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


LOG_PATTERNS = (
    re.compile(r"Logs:\s*(?P<body>[\s\S]+)", re.IGNORECASE),
    re.compile(r"console::log(?:_named_\w+)?\((?P<body>.*?)\)", re.IGNORECASE),
)


@dataclass(frozen=True)
class StateObservation:
    label: str
    value: str
    phase: str

    def to_dict(self) -> dict[str, str]:
        return {"label": self.label, "value": self.value, "phase": self.phase}


def build_default_verification_plan(
    *,
    contract_source: str,
    vuln_type: str = "",
    attack_mechanism: str = "",
) -> dict[str, Any]:
    source = contract_source or ""
    getters = _public_state_getters(source)
    functions = _public_functions(source)
    target_action = _select_target_action(functions, vuln_type + " " + attack_mechanism)
    state_queries = _select_state_queries(getters, vuln_type + " " + attack_mechanism)

    return {
        "target_action": target_action,
        "pre_state_queries": state_queries,
        "post_state_queries": state_queries,
        "expected_delta": _expected_delta(vuln_type, attack_mechanism),
        "evidence_log_prefixes": ["PRE_", "POST_", "DELTA_"],
        "status": "generated_default" if state_queries or target_action else "limited",
    }


def verify_differential_evidence(
    *,
    sandbox_result: dict[str, Any],
    generated_poc: str,
    verification_plan: dict[str, Any] | None,
) -> dict[str, Any]:
    plan = verification_plan or {}
    stdout = str((sandbox_result or {}).get("stdout") or "")
    stderr = str((sandbox_result or {}).get("stderr") or "")
    combined = stdout + "\n" + stderr
    observations = _extract_observations(combined)
    pre, post, deltas = _group_observations(observations)
    assertion_count = _count_assertions(generated_poc)
    has_pre_post = bool(pre) and bool(post)
    sandbox_success = bool((sandbox_result or {}).get("success"))
    confirmed = sandbox_success and (has_pre_post or assertion_count > 0)

    reason_parts: list[str] = []
    if sandbox_success:
        reason_parts.append("sandbox execution succeeded")
    else:
        reason_parts.append("sandbox execution did not succeed")
    if has_pre_post:
        reason_parts.append("pre/post state observations were found")
    elif assertion_count > 0:
        reason_parts.append(f"{assertion_count} concrete assertion(s) were present in the PoC")
    else:
        reason_parts.append("no structured state observations or assertions were found")

    return {
        "confirmed": confirmed,
        "confidence": "high" if sandbox_success and has_pre_post else "medium" if confirmed else "low",
        "reason": "; ".join(reason_parts) + ".",
        "target_action": plan.get("target_action") or "",
        "expected_delta": plan.get("expected_delta") or "",
        "pre": pre,
        "post": post,
        "deltas": deltas,
        "observations": [obs.to_dict() for obs in observations[:80]],
        "assertion_count": assertion_count,
        "structured_log_count": len(observations),
    }


def _public_state_getters(source: str) -> list[str]:
    getters: list[str] = []
    for line in source.splitlines():
        stripped = line.strip()
        if not stripped.endswith(";"):
            continue
        if " public " not in f" {stripped} ":
            continue
        if re.match(r"^(event|error|using|pragma|import)\b", stripped):
            continue
        before_assignment = stripped.split("=")[0].strip().rstrip(";")
        names = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", before_assignment)
        if names:
            getters.append(names[-1])
    return getters[:12]


def _public_functions(source: str) -> list[str]:
    names: list[str] = []
    for match in re.finditer(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*([^{};]*)", source or ""):
        tail = match.group(2) or ""
        if re.search(r"\b(public|external)\b", tail):
            names.append(match.group(1))
    return names[:30]


def _select_target_action(functions: list[str], text: str) -> str:
    lower = (text or "").lower()
    preferred = (
        "withdraw",
        "claim",
        "redeem",
        "swap",
        "liquidate",
        "borrow",
        "execute",
        "transfer",
        "mint",
        "burn",
    )
    for name in functions:
        lname = name.lower()
        if lname in lower or any(action in lname for action in preferred):
            return name
    return functions[0] if functions else ""


def _select_state_queries(getters: list[str], text: str) -> list[str]:
    lower = (text or "").lower()
    weighted = []
    for getter in getters:
        score = 0
        lname = getter.lower()
        if lname in lower:
            score += 3
        if any(token in lname for token in ("balance", "asset", "share", "supply", "reserve", "owner", "price", "reward")):
            score += 2
        weighted.append((score, getter))
    weighted.sort(key=lambda item: (-item[0], item[1]))
    selected = [name for score, name in weighted if score > 0][:6]
    if not selected:
        selected = getters[:4]
    return [f"{name}(...)" if _looks_mapping_getter(name) else f"{name}()" for name in selected]


def _looks_mapping_getter(name: str) -> bool:
    return name.lower() in {"balances", "allowance", "deposits", "shares", "rewards"}


def _expected_delta(vuln_type: str, attack_mechanism: str) -> str:
    text = f"{vuln_type} {attack_mechanism}".lower()
    if "reentr" in text:
        return "Attacker balance or recovered assets increases more than the recorded balance decreases."
    if "access" in text or "owner" in text:
        return "Privileged state changes after an action from an unauthorized caller."
    if "oracle" in text or "price" in text:
        return "Price-dependent accounting changes in the attacker's favor after manipulated pricing."
    if "share" in text or "vault" in text or "erc4626" in text:
        return "Share/asset accounting changes disproportionately in favor of the attacker."
    return "Relevant pre/post state changes should match the vulnerability mechanism."


def _extract_observations(text: str) -> list[StateObservation]:
    observations: list[StateObservation] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parsed = _parse_log_line(line)
        if parsed:
            observations.append(parsed)
    return observations


def _parse_log_line(line: str) -> StateObservation | None:
    cleaned = re.sub(r"^\s*(?:\[[^\]]+\]\s*)+", "", line).strip()
    match = re.search(r"\b(?P<label>(?:PRE|POST|DELTA)[A-Za-z0-9_ .:-]*)\s*[:=]\s*(?P<value>[-+xXa-fA-F0-9_.]+)", cleaned)
    if not match:
        match = re.search(r"\b(?P<label>(?:PRE|POST|DELTA)_[A-Za-z0-9_ .:-]+)\s+(?P<value>[-+xXa-fA-F0-9_.]+)", cleaned)
    if not match:
        return None
    label = match.group("label").strip().replace(" ", "_")
    value = match.group("value").strip()
    phase = "delta" if label.startswith("DELTA") else "pre" if label.startswith("PRE") else "post"
    normalized_label = re.sub(r"^(PRE|POST|DELTA)_?", "", label).strip("_:-")
    return StateObservation(label=normalized_label or label, value=value, phase=phase)


def _group_observations(
    observations: list[StateObservation],
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    pre: dict[str, str] = {}
    post: dict[str, str] = {}
    deltas: dict[str, str] = {}
    for obs in observations:
        if obs.phase == "pre":
            pre[obs.label] = obs.value
        elif obs.phase == "post":
            post[obs.label] = obs.value
        else:
            deltas[obs.label] = obs.value
    for label, before in pre.items():
        if label not in post or label in deltas:
            continue
        delta = _numeric_delta(before, post[label])
        if delta is not None:
            deltas[label] = str(delta)
    return pre, post, deltas


def _numeric_delta(before: str, after: str) -> int | None:
    try:
        return int(str(after), 0) - int(str(before), 0)
    except Exception:
        return None


def _count_assertions(poc: str) -> int:
    return len(
        re.findall(
            r"\bassert(?:Eq|Gt|Ge|Lt|Le|NotEq)\s*\(",
            poc or "",
        )
    )
