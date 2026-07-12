"""
Unified MCP server: a JSON-RPC gateway backed by ToolRegistry.

This module implements a stdin/stdout JSON-RPC protocol and exposes all
registered LangChain tools from ToolRegistry as MCP tools.

Usage:
    echo '{"jsonrpc":"2.0","id":"1","method":"list_tools"}' \\
      | python -m sandbox.mcp_server

When adding a tool, add @tool under runtime/ and ensure the registry bootstrap
registers it. The MCP server should not need changes.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict

# -- Django initialization -------------------------------------------
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

import django
django.setup()

from apps.tools.runtime import registry


# -- JSON-RPC handling -----------------------------------------------

def handle_request(req: Dict[str, Any]) -> Dict[str, Any]:
    """
    Handle one JSON-RPC request.

    Supported methods:
      - ping        health check
      - list_tools  list all registered tools, including input_schema
      - call_tool   call a tool by name and return the result
    """
    req_id = req.get("id")
    method = req.get("method")

    # ---- ping ----
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": "pong"}

    # ---- list_tools ----
    if method == "list_tools":
        tools = []
        for tool in registry.get_all():
            schema = {}
            if hasattr(tool, "args_schema") and tool.args_schema:
                schema = tool.args_schema.model_json_schema()
            tools.append(
                {
                    "name": tool.name,
                    "description": tool.description or "",
                    "input_schema": schema,
                }
            )
        return {"jsonrpc": "2.0", "id": req_id, "result": tools}

    # ---- call_tool ----
    if method == "call_tool":
        params = req.get("params") or {}
        tool_name = params.get("tool") or params.get("name", "")
        arguments = params.get("arguments") or {}

        if not tool_name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing tool name"},
            }

        result = registry.invoke(tool_name, **arguments)

        # Check whether the registry returned an error string.
        if isinstance(result, str) and (
            result.startswith("[Error]")
            or result.startswith("\u5de5\u5177 '")
        ):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": result},
            }

        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    # ---- unknown ----
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Unknown method: {method}"},
    }


# -- stdin/stdout main loop ------------------------------------------

def main() -> None:
    """
    Long-running process: read JSON-RPC requests from stdin line by line and print responses to stdout.

    Example:
        echo '{"jsonrpc":"2.0","id":"1","method":"list_tools"}' \\
          | python -m sandbox.mcp_server
    """
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            print(json.dumps(resp, ensure_ascii=False), flush=True)
            continue
        resp = handle_request(req)
        print(json.dumps(resp, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
