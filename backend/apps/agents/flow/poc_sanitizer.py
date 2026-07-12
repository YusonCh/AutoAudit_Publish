from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SanitizerIssue:
    code: str
    message: str
    severity: str = "warning"

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "severity": self.severity}


def sanitize_foundry_poc(
    poc_code: str,
    *,
    target_contract_source: str = "",
) -> dict[str, Any]:
    """
    Deterministically normalize PoC boilerplate and flag suspicious edits.

    The sanitizer is deliberately narrow. It fixes predictable Foundry hygiene
    issues, but does not invent exploit logic or patch target behavior.
    """
    original = poc_code or ""
    sanitized = _strip_markdown_fence(original).strip()
    sanitized = _fix_double_braces(sanitized)
    issues: list[SanitizerIssue] = []
    changes: list[str] = []

    if not sanitized:
        issues.append(SanitizerIssue("empty_poc", "PoC source is empty.", "error"))
        return _result(original, sanitized, issues, changes)

    if "// SPDX-License-Identifier:" not in sanitized:
        sanitized = "// SPDX-License-Identifier: MIT\n" + sanitized
        changes.append("added_spdx")

    if not re.search(r"^\s*pragma\s+solidity\s+[^;]+;", sanitized, flags=re.MULTILINE):
        pragma = _select_pragma(target_contract_source) or "pragma solidity ^0.8.23;"
        insert_at = _insert_after_spdx(sanitized)
        sanitized = sanitized[:insert_at] + pragma + "\n" + sanitized[insert_at:]
        changes.append("added_pragma")

    if "forge-std/Test.sol" not in sanitized:
        insert_at = _insert_after_pragmas_and_imports(sanitized)
        sanitized = sanitized[:insert_at] + 'import "forge-std/Test.sol";\n' + sanitized[insert_at:]
        changes.append("added_forge_std_import")

    sanitized = _normalize_target_import(sanitized, changes)
    sanitized = _remove_redeclared_target_definitions(
        sanitized,
        target_contract_source=target_contract_source,
        changes=changes,
    )
    sanitized = _ensure_target_import(sanitized, target_contract_source, changes)

    # Deduplicate SPDX lines — when _remove_redeclared_target_definitions
    # strips an inline target contract that had its own SPDX header, a
    # second SPDX line can remain in the file, causing "Multiple SPDX
    # license identifiers found in source file" from solc.
    sanitized = _deduplicate_spdx(sanitized)

    nonfaithful = _detect_nonfaithful_target_edits(sanitized, target_contract_source)
    issues.extend(nonfaithful)

    if "assertTrue(true)" in re.sub(r"\s+", "", sanitized):
        issues.append(
            SanitizerIssue(
                "stub_assertion",
                "PoC still contains assertTrue(true), which does not prove exploitability.",
                "error",
            )
        )

    if re.search(r"\bvm\.store\s*\(", sanitized):
        issues.append(
            SanitizerIssue(
                "raw_storage_write",
                "PoC uses vm.store; verify this is environment setup, not direct vulnerability fabrication.",
            )
        )

    if re.search(r"\bselfdestruct\s*\(", sanitized):
        issues.append(
            SanitizerIssue(
                "selfdestruct_in_poc",
                "PoC includes selfdestruct; ensure this is part of attacker behavior, not target mutation.",
            )
        )

    return _result(original, sanitized.strip() + "\n", issues, changes)


def issues_to_text(issues: list[dict[str, str]] | list[SanitizerIssue]) -> str:
    if not issues:
        return "(none)"
    lines = []
    for issue in issues:
        if isinstance(issue, SanitizerIssue):
            data = issue.to_dict()
        else:
            data = issue
        lines.append(f"- {data.get('severity', 'warning')}:{data.get('code')}: {data.get('message')}")
    return "\n".join(lines)


def _result(
    original: str,
    sanitized: str,
    issues: list[SanitizerIssue],
    changes: list[str],
) -> dict[str, Any]:
    issue_dicts = [issue.to_dict() for issue in issues]
    return {
        "poc_code": sanitized,
        "changed": sanitized != original,
        "changes": changes,
        "issues": issue_dicts,
        "fatal": any(issue.severity == "error" for issue in issues if issue.code in {"empty_poc", "target_contract_redefined"}),
    }


def _strip_markdown_fence(text: str) -> str:
    fenced = re.search(r"```(?:solidity)?\s*([\s\S]*?)\s*```", text or "", flags=re.IGNORECASE)
    return fenced.group(1) if fenced else text


def _fix_double_braces(text: str) -> str:
    """Fix LLM output artifacts: double curly braces {{ / }} → { / }.

    This is a common LLM formatting bug where braces get doubled,
    likely from Jinja2/template escaping or markdown code-fence
    processing.  The Solidity compiler rejects ``contract Foo {{``
    with "Function, variable, struct or modifier declaration expected".
    """
    if not text:
        return text
    # Only fix when doubled braces appear in structurally critical positions:
    # contract/library/interface declarations and top-level blocks.
    fixed = re.sub(
        r"(\b(?:contract|library|interface|abstract)\s+\w+(?:\s+is\s+[\w\s,]+)?)\s*\{\{",
        r"\1 {",
        text,
    )
    # Also fix remaining {{ and }} in the rest of the code
    fixed = fixed.replace("{{", "{").replace("}}", "}")
    return fixed


def _select_pragma(target: str) -> str | None:
    match = re.search(r"^\s*pragma\s+solidity\s+([^;]+);", target or "", flags=re.MULTILINE)
    if match:
        version = match.group(1).strip()
        if version:
            return f"pragma solidity {version};"
    return None


def _insert_after_spdx(code: str) -> int:
    match = re.search(r"^\s*// SPDX-License-Identifier:.*\n", code, flags=re.MULTILINE)
    return match.end() if match else 0


def _insert_after_pragmas_and_imports(code: str) -> int:
    insert_at = 0
    for match in re.finditer(r"^\s*(// SPDX-License-Identifier:.*|pragma\s+solidity\s+[^;]+;|import\s+[^;]+;)\s*\n", code, flags=re.MULTILINE):
        insert_at = max(insert_at, match.end())
    return insert_at


def _normalize_target_import(code: str, changes: list[str]) -> str:
    normalized = re.sub(
        r'import\s+["\'](?:\.\./)?src/Target\.sol["\'];',
        'import "../src/Target.sol";',
        code,
    )
    if normalized != code:
        changes.append("normalized_target_import")
    return normalized


def _ensure_target_import(code: str, target_contract_source: str, changes: list[str]) -> str:
    if not _target_declared_names(target_contract_source):
        return code
    if re.search(r'import\s+["\'](?:\.\./)?src/Target\.sol["\'];', code):
        return code
    insert_at = _insert_after_pragmas_and_imports(code)
    changes.append("added_target_import")
    return code[:insert_at] + 'import "../src/Target.sol";\n' + code[insert_at:]


def _remove_redeclared_target_definitions(
    code: str,
    *,
    target_contract_source: str,
    changes: list[str],
) -> str:
    target_names = _target_declared_names(target_contract_source)
    if not target_names:
        return code

    spans: list[tuple[int, int, str]] = []
    for match in re.finditer(
        r"(?m)^[ \t]*(?:abstract\s+)?(?:contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\b",
        code,
    ):
        name = match.group(1)
        if name not in target_names:
            continue
        end = _find_declaration_end(code, match.end())
        if end is None:
            continue
        segment = code[match.start() : end]
        if re.search(rf"\bcontract\s+{re.escape(name)}\b[^{{;]*\bis\s+Test\b", segment):
            continue
        spans.append((match.start(), end, name))

    if not spans:
        return code

    stripped = code
    removed_names: list[str] = []
    for start, end, name in reversed(spans):
        while end < len(stripped) and stripped[end] in " \t\r\n":
            end += 1
        stripped = stripped[:start] + stripped[end:]
        removed_names.append(name)

    removed = ", ".join(sorted(set(removed_names)))
    changes.append(f"removed_redeclared_target:{removed}")
    return stripped


def _target_declared_names(target_contract_source: str) -> set[str]:
    return set(
        re.findall(
            r"\b(?:contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)",
            target_contract_source or "",
        )
    )


def _find_declaration_end(code: str, after_header: int) -> int | None:
    open_brace = code.find("{", after_header)
    semicolon = code.find(";", after_header)
    if semicolon != -1 and (open_brace == -1 or semicolon < open_brace):
        return semicolon + 1
    if open_brace == -1:
        return None

    depth = 0
    for idx in range(open_brace, len(code)):
        char = code[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return idx + 1
    return None


def _deduplicate_spdx(code: str) -> str:
    """Keep only the first SPDX line and drop all subsequent ones.

    When the LLM copies a target contract inline into the PoC and the
    sanitizer later removes that inline definition, any SPDX header that
    belonged to the removed contract remains in the file, resulting in
    ``Multiple SPDX license identifiers found in source file`` from solc.
    """
    lines = code.splitlines()
    seen_spdx = False
    kept: list[str] = []
    for line in lines:
        if re.match(r"^\s*//\s*SPDX-License-Identifier:", line):
            if seen_spdx:
                continue
            seen_spdx = True
        kept.append(line)
    return "\n".join(kept)


def _detect_nonfaithful_target_edits(
    poc_code: str,
    target_contract_source: str,
) -> list[SanitizerIssue]:
    issues: list[SanitizerIssue] = []
    target_names = _target_declared_names(target_contract_source)
    if not target_names:
        return issues

    declared_names = re.findall(r"\b(?:contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)", poc_code or "")
    test_names = {
        name
        for name in declared_names
        if re.search(rf"\bcontract\s+{re.escape(name)}\b[^{{;]*\bis\s+Test\b", poc_code)
    }
    shadowed = sorted((set(declared_names) - test_names) & target_names)
    if shadowed:
        issues.append(
            SanitizerIssue(
                "target_contract_redefined",
                "PoC redeclares target contract(s) also supplied by Target.sol: "
                + ", ".join(shadowed)
                + ". Import/use the real target instead of redefining it.",
                "error",
            )
        )
    return issues
