"""
Foundry sandbox LangChain @tool wrappers.

Registers FoundrySandbox as standard LangChain tools managed by ToolRegistry.
Tools can be bound to an LLM/ReAct agent or called directly inside LangGraph nodes.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Optional

from langchain_core.tools import tool

from sandbox.runner import FoundrySandbox, SandboxConfig

logger = logging.getLogger(__name__)


def _strip_solidity_fence(text: str) -> str:
    """Strip markdown code fence and fix common LLM formatting artifacts."""
    match = re.search(r"```(?:solidity)?\s*([\s\S]*?)\s*```", text or "", flags=re.IGNORECASE)
    result = (match.group(1) if match else text or "").strip()
    # Fix double curly braces: common LLM output artifact ({{ → {, }} → })
    if "{{" in result or "}}" in result:
        result = result.replace("{{", "{").replace("}}", "}")
    return result


def _classify_repair_failure(logs: str) -> str:
    lower = (logs or "").lower()
    if "not owner" in lower:
        return "owner/caller mismatch"
    if "insufficient balance" in lower:
        return "msg.sender balance mismatch"
    if "transferownership" in lower and "not found" in lower:
        return "hallucinated helper function"
    if "member" in lower and "not found" in lower:
        return "undefined function call"
    if "compiler run failed" in lower or "parsererror" in lower or "typeerror" in lower:
        return "compile error"
    if "transfer failed" in lower:
        return "eth transfer/fallback failure"
    if "assert" in lower:
        return "assertion mismatch"
    return "test failure"


def _solidity_inventory(source: str, *, label: str) -> str:
    """Small source inventory for repair prompts; not a parser, just guardrails."""
    if not source:
        return f"{label}: (not provided)"

    lines: list[str] = [f"{label} inventory:"]
    contract_pattern = re.compile(
        r"\b(?:contract|interface|library)\s+(\w+)[^{]*\{([\s\S]*?)(?=\n\})",
        re.MULTILINE,
    )
    function_pattern = re.compile(
        r"\b(function|constructor|receive|fallback)\s*([A-Za-z_]\w*)?\s*\(([^)]*)\)"
    )
    public_var_pattern = re.compile(
        r"\b(?:mapping\s*\([^;]+?\)|address|uint\d*|int\d*|bool|string|bytes\d*)\s+public\s+(\w+)"
    )

    for match in contract_pattern.finditer(source[:18000]):
        name = match.group(1)
        body = match.group(2)
        lines.append(f"- {name}")
        vars_found = public_var_pattern.findall(body)
        if vars_found:
            lines.append("  public state: " + ", ".join(vars_found[:12]))
        funcs = []
        for fn in function_pattern.finditer(body):
            kind = fn.group(1)
            fn_name = fn.group(2) or kind
            args = " ".join((fn.group(3) or "").split())
            funcs.append(f"{fn_name}({args})")
        if funcs:
            lines.append("  callable/defined functions: " + "; ".join(funcs[:18]))
        if "owner = msg.sender" in body:
            lines.append("  owner model: sets owner = msg.sender")
        if "balances[msg.sender]" in body:
            lines.append("  msg.sender balance model: reads/writes balances[msg.sender]")

    if len(lines) == 1:
        return f"{label}: no contract inventory extracted"
    return "\n".join(lines[:80])


def _repair_history_text(history: list[dict]) -> str:
    if not history:
        return "(none yet)"
    rows = []
    for item in history[-4:]:
        rows.append(
            "- Attempt {attempt}: {failure_kind}; previous repair head: {fixed_head}".format(
                attempt=item.get("attempt", "?"),
                failure_kind=item.get("failure_kind") or "unknown",
                fixed_head=(item.get("fixed_head") or "").replace("\n", " ")[:240],
            )
        )
    return "\n".join(rows)


def _repair_owner_prank_mismatch(poc: str, logs: str) -> str:
    """
    Deterministic cleanup for a common Foundry helper-contract mistake.

    When a helper contract stores `owner = msg.sender` in its constructor, the
    owner is usually the test contract. If the test later pranks as an EOA or as
    the helper contract before calling `helper.attack()`, helper-side
    `require(msg.sender == owner, "not owner")` still fails. Removing that prank
    lets the test contract call the helper as its actual owner.
    """
    if "not owner" not in (logs or "").lower():
        return poc
    if 'owner = msg.sender' not in poc or '"not owner"' not in poc:
        return poc

    helper_vars = re.findall(r"(\w+)\s*public\s+(\w+)\s*;", poc)
    for _type_name, var_name in helper_vars:
        call_pattern = re.escape(var_name) + r"\.attack\s*\("
        if not re.search(call_pattern, poc):
            continue
        prank_then_call = re.compile(
            r"(?m)^[ \t]*vm\.prank\([^\n;]+\);\s*\n([ \t]*"
            + re.escape(var_name)
            + r"\.attack\s*\([^;]*\);\s*)"
        )
        fixed = prank_then_call.sub(r"\1", poc)
        if fixed != poc:
            return fixed
    return poc


def _repair_poc_with_llm(
    current_poc: str,
    logs: str,
    attempt: int,
    *,
    target_contract_source: str = "",
    repair_history: list[dict] | None = None,
) -> str:
    """
    Best-effort MCP-level PoC repair.

    This keeps the sandbox tool self-healing without making the Foundry runner
    itself depend on application state. If the app LLM service is unavailable,
    the exception is captured by run_with_repair and returned in history.
    """
    try:
        from langchain_core.messages import HumanMessage, SystemMessage
        from apps.iam.llm_service import invoke_llm
    except Exception as exc:  # pragma: no cover - depends on Django app context
        raise RuntimeError(f"MCP repair unavailable: {exc}") from exc

    failure_kind = _classify_repair_failure(logs)
    target_inventory = _solidity_inventory(target_contract_source, label="Target.sol")
    poc_inventory = _solidity_inventory(current_poc, label="Current PoC")
    history_text = _repair_history_text(repair_history or [])

    system_prompt = """You repair Foundry Solidity PoC tests for smart-contract audit verification.

Hard boundaries:
- Repair only the PoC/test file. Do not modify, redeclare, or paste the target contract.
- Preserve `import "../src/Target.sol";`.
- Return only one complete Solidity `.t.sol` file. No markdown, no explanation.
- Do not invent helper methods, target methods, modifiers, interfaces, or ownership APIs that don't exist.
- You MAY add imports from @openzeppelin/ (OpenZeppelin Contracts v5.0.0) and @solmate/ (solmate)
  when the PoC references types like IERC20, IERC721, SafeERC20, ERC20 etc. that are missing.
- Only call functions that appear in the supplied Target.sol inventory/source or current PoC helper contracts.
- If a function is not present, fix the caller/setup/funding/assertion instead of assuming that function exists.
- Keep meaningful PRE_/POST_/DELTA_ logs and concrete assertions.
"""

    prompt = f"""Repair attempt: {attempt}
Failure classification: {failure_kind}

Execution output:
```
{logs[:5000]}
```

Target contract source:
```solidity
{target_contract_source[:10000] or "// Target source was not provided to this repair attempt."}
```

{target_inventory}

{poc_inventory}

Previous repair attempts:
{history_text}

Current PoC:
```solidity
{current_poc[:12000]}
```

Repair rules:
- For `not owner`: identify which contract owns the failing function. If a helper contract sets `owner = msg.sender` in its constructor and the test contract deployed it, call helper functions directly from the test contract. Do not prank as `address(helper)` or an unrelated EOA before calling owner-only helper methods.
- Never fix `not owner` by calling `transferOwnership` unless that exact function is defined in the current PoC helper or Target.sol.
- For target mappings keyed by `msg.sender`, the account or contract that calls `withdraw`, `redeem`, `claim`, or similar must be the same account or contract that was credited by `deposit`, `seed`, or equivalent setup.
- In a reentrancy PoC, if `target.withdraw()` is called from the attacker contract, then setup must credit `address(attacker)`, not an EOA, unless the target explicitly supports delegated balances.
- For payable target contracts, use `address payable` or `payable(address(target))` where Solidity requires it.
- If the test assertion is too strong, weaken it to prove the intended exploit delta instead of demanding full drain.
- If the previous repair introduced an undefined function call, remove that call and solve the underlying setup/caller issue.
"""

    response = invoke_llm(
        app="sandbox",
        workflow="mcp_sandbox",
        node="repair_poc",
        messages=[
            SystemMessage(content=system_prompt),
            HumanMessage(content=prompt),
        ],
        temperature=0.1,
        max_tokens=3800,
        expect_json=False,
    )
    fixed = _strip_solidity_fence(response.content)
    if not fixed:
        raise RuntimeError("MCP repair returned empty PoC")
    return _repair_owner_prank_mismatch(fixed, logs)


def _make_repair_callback(target_contract_source: str):
    repair_history: list[dict] = []

    def _repair(current_poc: str, logs: str, attempt: int) -> str:
        fixed = _repair_poc_with_llm(
            current_poc,
            logs,
            attempt,
            target_contract_source=target_contract_source,
            repair_history=repair_history,
        )
        repair_history.append(
            {
                "attempt": attempt,
                "failure_kind": _classify_repair_failure(logs),
                "fixed_head": fixed[:800],
            }
        )
        return fixed

    return _repair


# ---------------------------------------------------------------
# Tool implementation
# ---------------------------------------------------------------

@tool
def run_forge_test(
    poc_source: str,
    target_contract_source: Optional[str] = None,
    max_retries: int = 3,
    fork_block_number: Optional[int] = None,
    eth_rpc_url: Optional[str] = None,
) -> str:
    """
    Run forge test inside the Docker Foundry sandbox.

    Args:
        poc_source: Solidity source for the Foundry test contract, usually the PoC .t.sol content.
        target_contract_source: Optional Solidity contract source written beside the test before forge runs.
        max_retries: Maximum retry count from 1 to 5. Defaults to 3.
        fork_block_number: Optional fork block number.
        eth_rpc_url: Optional Ethereum RPC URL. If omitted, the default public endpoint is used.

    Returns:
        JSON string containing execution status, history, and summary.
    """
    cfg_kwargs = {}
    if fork_block_number is not None:
        cfg_kwargs["fork_block_number"] = fork_block_number
    if eth_rpc_url is not None and eth_rpc_url.strip():
        cfg_kwargs["eth_rpc_url"] = eth_rpc_url.strip()

    try:
        sandbox = FoundrySandbox(SandboxConfig(**cfg_kwargs))
    except Exception as exc:
        return json.dumps(
            {"success": False, "error": f"Sandbox initialization failed: {exc}"},
            ensure_ascii=False,
        )

    max_retries = max(1, min(max_retries, 5))

    try:
        result, history = sandbox.run_with_repair(
            initial_poc=poc_source,
            target_contract_source=target_contract_source,
            max_retries=max_retries,
            repair_callback=(
                _make_repair_callback(target_contract_source or "")
                if max_retries > 1
                else None
            ),
        )
    except Exception as exc:
        return json.dumps(
            {"success": False, "error": f"Sandbox execution failed: {exc}"},
            ensure_ascii=False,
        )

    history_list = list(history)
    result_dict = result.to_dict()
    final_poc = ""
    for item in reversed(history_list):
        if isinstance(item, dict) and (item.get("repaired_poc") or item.get("poc")):
            final_poc = item.get("repaired_poc") or item.get("poc") or ""
            break

    output = {
        **result_dict,
        "attempts": len(history_list),
        "history": history_list,
        "final_poc": final_poc or poc_source,
        "final_result": result_dict,
    }

    return json.dumps(output, ensure_ascii=False, indent=2)


@tool
def repair_poc(
    poc_source: str = "",
    current_poc: str = "",
    target_contract_source: str = "",
    compiler_errors: Optional[str] = None,
    stdout: str = "",
    stderr: str = "",
    logs: str = "",
    error_logs: str = "",
    rag_context: str = "",
) -> str:
    """
    Repair a failed Foundry PoC test with the same LLM repair logic used by run_forge_test.

    Args:
        poc_source: Current failing PoC source. Kept for backend node compatibility.
        current_poc: Alias for poc_source.
        target_contract_source: Target contract source used as repair context.
        compiler_errors: Compiler diagnostics from forge.
        stdout: forge stdout.
        stderr: forge stderr.
        logs: Pre-combined forge logs.
        error_logs: Alias for logs.
        rag_context: Optional retrieved PoC/reference context.

    Returns:
        JSON string containing success, repaired_poc, and error.
    """
    source = current_poc or poc_source
    combined_logs = "\n".join(
        part
        for part in (
            logs,
            error_logs,
            compiler_errors or "",
            stdout or "",
            stderr or "",
            rag_context or "",
        )
        if str(part or "").strip()
    )
    if not source.strip():
        return json.dumps(
            {"success": False, "repaired_poc": "", "error": "No PoC source provided."},
            ensure_ascii=False,
        )

    try:
        repaired = _repair_poc_with_llm(
            source,
            combined_logs,
            1,
            target_contract_source=target_contract_source or "",
            repair_history=[],
        )
    except Exception as exc:
        return json.dumps(
            {"success": False, "repaired_poc": "", "error": str(exc)},
            ensure_ascii=False,
        )

    return json.dumps(
        {"success": True, "repaired_poc": repaired, "error": None},
        ensure_ascii=False,
        indent=2,
    )


def _parse_gas_report(stdout: str) -> dict:
    """Extract a compact gas report from forge --gas-report output."""
    entries: list[dict] = []
    current_contract: Optional[str] = None

    for line in (stdout or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        contract_match = re.search(r"(src/\S+):(\w+)", stripped)
        if contract_match:
            current_contract = contract_match.group(0)
            continue

        if not stripped.startswith("|"):
            continue

        parts = [p.strip() for p in stripped.split("|") if p.strip()]
        if len(parts) < 2 or parts[0].lower() in {"function", "method"}:
            continue
        if len(parts) >= 6 and all(re.match(r"^[\d,]+$", p) for p in parts[1:6]):
            entries.append(
                {
                    "contract": current_contract or "",
                    "method": parts[0],
                    "min": int(parts[1].replace(",", "")),
                    "avg": int(parts[2].replace(",", "")),
                    "median": int(parts[3].replace(",", "")),
                    "max": int(parts[4].replace(",", "")),
                    "calls": int(parts[5].replace(",", "")),
                }
            )

    total_gas = None
    total_match = re.search(r"total gas used:\s*([\d,]+)", stdout or "", re.IGNORECASE)
    if total_match:
        total_gas = int(total_match.group(1).replace(",", ""))

    return {
        "entries": entries,
        "total_gas_used": total_gas,
        "contract_count": len({e["contract"] for e in entries if e.get("contract")}),
    }


@tool
def gas_profile(
    poc_source: str,
    target_contract_source: str = "",
    fork_block_number: Optional[int] = None,
    eth_rpc_url: Optional[str] = None,
    timeout_seconds: int = 60,
) -> str:
    """
    Run forge test with --gas-report and return a compact gas profile.
    """
    cfg_kwargs: dict = {"timeout_seconds": max(1, min(int(timeout_seconds or 60), 120))}
    if fork_block_number is not None:
        cfg_kwargs["fork_block_number"] = fork_block_number
    if eth_rpc_url is not None and eth_rpc_url.strip():
        cfg_kwargs["eth_rpc_url"] = eth_rpc_url.strip()

    try:
        sandbox = FoundrySandbox(SandboxConfig(**cfg_kwargs))
        result = sandbox.run_gas_report(
            poc_source,
            target_contract_source=target_contract_source or None,
        )
    except Exception as exc:
        return json.dumps(
            {"success": False, "gas_report": None, "test_summary": None, "error": str(exc)},
            ensure_ascii=False,
        )

    return json.dumps(
        {
            "success": result.success,
            "gas_report": _parse_gas_report(result.stdout or ""),
            "test_summary": result.test_summary,
            "error": None if result.success else (result.compiler_errors or result.stderr or result.error_type),
        },
        ensure_ascii=False,
        indent=2,
    )


@tool
def sandbox_health() -> str:
    """
    Check Docker, the Foundry sandbox image, and forge availability.
    """
    try:
        health = FoundrySandbox.check_health(timeout=10)
    except Exception as exc:
        health = {
            "docker_ok": False,
            "image_ok": False,
            "foundry_version": None,
            "error": str(exc),
        }
    return json.dumps(health, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------
# Tool list
# ---------------------------------------------------------------

SANDBOX_TOOLS = [run_forge_test, repair_poc, gas_profile, sandbox_health]
