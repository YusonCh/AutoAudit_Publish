"""Client helpers for invoking sandbox tools through the MCP ToolRegistry."""

from __future__ import annotations

import json
from typing import Any

from apps.tools.runtime.agent_sandbox import registry


def invoke_sandbox_tool(name: str, **kwargs: Any) -> dict[str, Any]:
    """Invoke a sandbox registry tool and parse a JSON object response."""
    raw = registry.invoke(name, **kwargs)
    try:
        data = json.loads(raw)
    except Exception as exc:
        return {"success": False, "error": f"{name} returned non-JSON output: {exc}", "raw": raw}
    if isinstance(data, dict):
        return data
    return {"success": False, "error": f"{name} returned a non-object JSON payload.", "raw": data}


def run_forge_test_mcp(
    *,
    poc_source: str,
    target_contract_source: str = "",
    max_retries: int = 1,
    fork_block_number: int | None = None,
    eth_rpc_url: str | None = None,
) -> dict[str, Any]:
    """Invoke the registered run_forge_test MCP tool and return its JSON payload."""
    kwargs: dict[str, Any] = {
        "poc_source": poc_source,
        "target_contract_source": target_contract_source or None,
        "max_retries": max(1, min(int(max_retries or 1), 5)),
    }
    if fork_block_number is not None:
        kwargs["fork_block_number"] = fork_block_number
    if eth_rpc_url:
        kwargs["eth_rpc_url"] = eth_rpc_url

    data = invoke_sandbox_tool("run_forge_test", **kwargs)
    if "raw" in data:
        return {
            "success": False,
            "exit_code": None,
            "stdout": "",
            "stderr": str(data.get("raw") or ""),
            "error": data.get("error") or "MCP run_forge_test returned an invalid payload.",
            "error_type": "mcp_error",
            "compiler_errors": None,
            "test_summary": None,
            "timed_out": False,
            "history": [],
        }

    data.setdefault("history", [])
    data.setdefault("success", False)
    data.setdefault("error_type", data.get("error_type") or ("infra_error" if data.get("error") else None))
    return data
