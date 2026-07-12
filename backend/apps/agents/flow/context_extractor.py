from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any


RISKY_ACTIONS = (
    "withdraw",
    "claim",
    "redeem",
    "swap",
    "execute",
    "liquidate",
    "borrow",
    "repay",
    "stake",
    "unstake",
    "harvest",
    "mint",
    "burn",
    "transfer",
)

INVERSE_ACTIONS = {
    "withdraw": ("deposit", "stake", "mint"),
    "redeem": ("deposit", "mint"),
    "claim": ("stake", "deposit", "update", "notify"),
    "unstake": ("stake", "deposit"),
    "borrow": ("deposit", "supply", "collateral"),
    "repay": ("borrow",),
    "liquidate": ("borrow", "deposit", "setprice", "updateprice"),
    "swap": ("addliquidity", "sync", "setprice", "update"),
    "burn": ("mint",),
    "transfer": ("approve", "mint"),
}


@dataclass(frozen=True)
class SolidityBlock:
    kind: str
    name: str
    signature: str
    body: str
    start: int
    end: int

    @property
    def source(self) -> str:
        return self.body


def extract_bug_context(contract_source: str, *, hypothesis: str = "") -> dict[str, Any]:
    """
    Build a focused, SmartPoC-style bug context without requiring a Solidity parser.

    This is intentionally conservative: it extracts likely relevant functions and
    metadata for the LLM prompt, while the sandbox still receives the full target
    source for compilation.
    """
    source = contract_source or ""
    blocks = _extract_blocks(source)
    functions = [b for b in blocks if b.kind in ("function", "constructor", "fallback", "receive")]
    modifiers = [b for b in blocks if b.kind == "modifier"]
    state_variables = _extract_state_variables(source, blocks)
    selected, reasons = _select_relevant_blocks(functions, modifiers, state_variables, hypothesis)

    selected_sorted = sorted(selected.values(), key=lambda b: b.start)
    focused_source = _render_focused_context(
        source=source,
        selected_blocks=selected_sorted,
        modifiers=modifiers,
        state_variables=state_variables,
        reasons=reasons,
        total_functions=len(functions),
    )

    return {
        "focused_source": focused_source,
        "total_functions": len(functions),
        "selected_functions": [
            {
                "kind": block.kind,
                "name": block.name,
                "signature": block.signature,
                "reason": reasons.get(block.name, "selected"),
            }
            for block in selected_sorted
        ],
        "omitted_function_count": max(0, len(functions) - len(selected_sorted)),
        "state_variables": state_variables[:80],
        "modifiers": [m.name for m in modifiers],
        "contracts": _extract_contract_names(source),
        "summary": (
            f"Selected {len(selected_sorted)} of {len(functions)} callable block(s); "
            f"omitted {max(0, len(functions) - len(selected_sorted))} lower-relevance block(s)."
        ),
    }


def _extract_blocks(source: str) -> list[SolidityBlock]:
    pattern = re.compile(
        r"\b(?P<kind>function|constructor|fallback|receive|modifier)\b"
        r"(?P<tail>[^{};]*?)\{",
        re.MULTILINE,
    )
    blocks: list[SolidityBlock] = []
    for match in pattern.finditer(source):
        open_brace = source.find("{", match.start())
        close_brace = _find_matching_brace(source, open_brace)
        if close_brace == -1:
            continue
        kind = match.group("kind")
        tail = match.group("tail") or ""
        if kind in ("constructor", "fallback", "receive"):
            name = kind
        else:
            name_match = re.search(r"\s+([A-Za-z_][A-Za-z0-9_]*)", tail)
            name = name_match.group(1) if name_match else kind
        signature = " ".join(source[match.start() : open_brace].strip().split())
        blocks.append(
            SolidityBlock(
                kind=kind,
                name=name,
                signature=signature,
                body=source[match.start() : close_brace + 1],
                start=match.start(),
                end=close_brace + 1,
            )
        )
    return blocks


def _find_matching_brace(source: str, open_brace: int) -> int:
    if open_brace < 0 or open_brace >= len(source):
        return -1
    depth = 0
    in_string: str | None = None
    escaped = False
    i = open_brace
    while i < len(source):
        ch = source[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_string:
                in_string = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_string = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_state_variables(source: str, blocks: list[SolidityBlock]) -> list[str]:
    masked = list(source)
    for block in blocks:
        for i in range(block.start, min(block.end, len(masked))):
            masked[i] = "\n"
    outside = "".join(masked)
    variables: list[str] = []
    for raw in outside.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if not line.endswith(";"):
            continue
        if re.match(r"^(pragma|import|using|event|error)\b", line):
            continue
        if re.match(r"^(struct|enum|contract|interface|library)\b", line):
            continue
        if re.search(r"\b(public|private|internal|external|constant|immutable)\b", line) or re.match(
            r"^(mapping|uint|int|address|bool|string|bytes|IERC|ERC|[A-Z][A-Za-z0-9_]*)\b",
            line,
        ):
            variables.append(line[:240])
    return variables


def _select_relevant_blocks(
    functions: list[SolidityBlock],
    modifiers: list[SolidityBlock],
    state_variables: list[str],
    hypothesis: str,
) -> tuple[dict[str, SolidityBlock], dict[str, str]]:
    by_name = {f.name.lower(): f for f in functions}
    selected: dict[str, SolidityBlock] = {}
    reasons: dict[str, str] = {}

    def add(block: SolidityBlock | None, reason: str) -> None:
        if block is None:
            return
        key = block.name
        if key not in selected:
            selected[key] = block
            reasons[key] = reason

    hypothesis_lower = (hypothesis or "").lower()
    function_scores: list[tuple[int, SolidityBlock, str]] = []
    for block in functions:
        name = block.name.lower()
        text = (block.signature + "\n" + block.body[:1200]).lower()
        score = 0
        reason_parts: list[str] = []
        if block.kind == "constructor" or name in ("initialize", "init"):
            score += 6
            reason_parts.append("constructor/initializer")
        for action in RISKY_ACTIONS:
            if action in name:
                score += 5
                reason_parts.append(f"risky action: {action}")
                break
        if any(token in text for token in (".call{value", ".call(", "delegatecall", "selfdestruct")):
            score += 5
            reason_parts.append("external value/control transfer")
        if any(token in text for token in ("onlyowner", "owner", "admin", "role", "oracle", "price", "shares", "reward", "reserve")):
            score += 2
            reason_parts.append("security/economic state")
        if hypothesis_lower and any(part for part in re.split(r"[^a-z0-9_]+", name) if part and part in hypothesis_lower):
            score += 3
            reason_parts.append("matches hypothesis")
        visibility = _visibility(block.signature)
        if visibility in ("public", "external"):
            score += 1
        if score > 0:
            function_scores.append((score, block, ", ".join(reason_parts) or "relevance score"))

    function_scores.sort(key=lambda item: (-item[0], item[1].start))
    for _, block, reason in function_scores[:8]:
        add(block, reason)

    for block in list(selected.values()):
        lname = block.name.lower()
        for inverse in INVERSE_ACTIONS.get(lname, ()):
            add(by_name.get(inverse), f"semantic inverse/preparation for {block.name}")
        for called_name in _called_functions(block.body):
            called = by_name.get(called_name.lower())
            if called and _visibility(called.signature) in ("internal", "private", ""):
                add(called, f"internal wrapper flow from {block.name}")

    state_tokens = _state_tokens(state_variables)
    for block in list(selected.values()):
        used = {token for token in state_tokens if re.search(rf"\b{re.escape(token)}\b", block.body)}
        if not used:
            continue
        for candidate in functions:
            if candidate.name in selected:
                continue
            overlap = [token for token in used if re.search(rf"\b{re.escape(token)}\b", candidate.body)]
            if overlap and _visibility(candidate.signature) in ("public", "external"):
                add(candidate, f"state-coupled via {', '.join(overlap[:3])}")

    modifier_names = {m.name: m for m in modifiers}
    for block in list(selected.values()):
        for mod_name, mod_block in modifier_names.items():
            if re.search(rf"\b{re.escape(mod_name)}\b", block.signature):
                selected[mod_block.name] = mod_block
                reasons[mod_block.name] = f"modifier used by {block.name}"

    if not selected and functions:
        for block in functions[: min(5, len(functions))]:
            add(block, "fallback: first callable blocks")

    return selected, reasons


def _visibility(signature: str) -> str:
    match = re.search(r"\b(public|external|internal|private)\b", signature or "")
    return match.group(1) if match else ""


def _called_functions(body: str) -> set[str]:
    names = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", body or ""))
    return names - {"require", "assert", "revert", "emit", "if", "for", "while"}


def _state_tokens(lines: list[str]) -> set[str]:
    tokens: set[str] = set()
    for line in lines:
        cleaned = line.split("=")[0].strip().rstrip(";")
        matches = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cleaned)
        if matches:
            tokens.add(matches[-1])
    return {t for t in tokens if len(t) > 2}


def _render_focused_context(
    *,
    source: str,
    selected_blocks: list[SolidityBlock],
    modifiers: list[SolidityBlock],
    state_variables: list[str],
    reasons: dict[str, str],
    total_functions: int,
) -> str:
    headers = []
    headers.extend(re.findall(r"^\s*// SPDX-License-Identifier:.*$", source, flags=re.MULTILINE)[:1])
    headers.extend(re.findall(r"^\s*pragma\s+solidity\s+[^;]+;", source, flags=re.MULTILINE)[:3])
    headers.extend(re.findall(r"^\s*import\s+[^;]+;", source, flags=re.MULTILINE)[:12])
    contracts = ", ".join(_extract_contract_names(source)) or "(unknown)"
    parts = [
        "\n".join(headers).strip(),
        f"// AutoAudit focused bug context for contract(s): {contracts}",
        f"// Selected {len(selected_blocks)} of {total_functions} callable block(s).",
    ]
    if state_variables:
        parts.append("// Relevant state declarations observed outside functions:\n" + "\n".join(state_variables[:40]))
    if modifiers:
        selected_modifier_names = {b.name for b in selected_blocks if b.kind == "modifier"}
        modifier_lines = [
            f"// modifier {m.name}: {m.signature}"
            for m in modifiers
            if m.name in selected_modifier_names or len(modifiers) <= 4
        ]
        if modifier_lines:
            parts.append("// Modifier/control context:\n" + "\n".join(modifier_lines[:8]))
    block_text = []
    for block in selected_blocks:
        block_text.append(f"// Reason: {reasons.get(block.name, 'selected')}\n{block.source}")
    parts.append("\n\n".join(block_text) if block_text else source[:8000])
    return "\n\n".join(part for part in parts if part.strip())[:12000]


def _extract_contract_names(source: str) -> list[str]:
    return re.findall(r"\b(?:contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)", source or "")


def context_to_log_payload(context: dict[str, Any]) -> dict[str, Any]:
    return {
        "summary": context.get("summary"),
        "total_functions": context.get("total_functions"),
        "selected_functions": context.get("selected_functions"),
        "omitted_function_count": context.get("omitted_function_count"),
        "contracts": context.get("contracts"),
    }


def context_to_jsonable(context: dict[str, Any]) -> dict[str, Any]:
    return asdict(context) if hasattr(context, "__dataclass_fields__") else dict(context)
