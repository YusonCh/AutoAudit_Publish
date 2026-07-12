"""
ToolRegistry: central tool registration and dispatch.

Responsibilities:
1. Discover and register all LangChain @tool instances.
2. Invoke tools by name: registry.invoke("read_file", path="/tmp/Token.sol").
3. Provide all tools for bind_tools: registry.get_all().
4. Sync metadata to the ToolDefinition database table through registry.sync_to_db().

Usage:
    from apps.tools.runtime.registry import registry

    # Get all tools for bind_tools or a ReAct agent.
    tools = registry.get_all()

    # Invoke by name.
    result = registry.invoke("read_file", path="/tmp/Vault.sol")

    # Sync to the database in a Django environment.
    registry.sync_to_db()
"""

from __future__ import annotations

import importlib
import logging
from typing import Any, Dict, List, Optional

from langchain_core.tools import BaseTool

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------
# ToolRegistry
# ---------------------------------------------------------------

class ToolRegistry:
    """
    Tool registry singleton.

    Attributes:
        _tools: {tool_name: BaseTool} registered LangChain tools.
        _categories: {tool_name: str} category values used by sync_to_db.
    """

    def __init__(self):
        self._tools: Dict[str, BaseTool] = {}
        self._categories: Dict[str, str] = {}

    # -------- Registration --------

    def register(self, tool: BaseTool, category: str = "other") -> None:
        """
        Register a LangChain BaseTool.

        Args:
            tool: Function decorated with LangChain @tool, or a StructuredTool.
            category: ToolDefinition.Category value.
        """
        name = tool.name
        if name in self._tools:
            logger.warning("duplicate tool registration; overriding: %s", name)
        self._tools[name] = tool
        self._categories[name] = category
        logger.debug("registered tool: %s (category=%s)", name, category)

    def register_all(self, tools: List[BaseTool], category: str = "other") -> None:
        """Register multiple tools under the same category."""
        for t in tools:
            self.register(t, category)

    def unregister(self, name: str) -> bool:
        """Unregister a tool by name and return whether it existed."""
        existed = self._tools.pop(name, None)
        self._categories.pop(name, None)
        if existed:
            logger.info("unregistered tool: %s", name)
        return existed is not None

    # -------- Query --------

    def get(self, name: str) -> Optional[BaseTool]:
        """Return a tool instance by name."""
        return self._tools.get(name)

    def get_all(self) -> List[BaseTool]:
        """
        Return all registered tools.

        This can be passed directly to bind_tools / create_react_agent:
            llm.bind_tools(registry.get_all())
        """
        return list(self._tools.values())

    def get_names(self) -> List[str]:
        """Return all tool names."""
        return list(self._tools.keys())

    def get_by_category(self, category: str) -> List[BaseTool]:
        """Return tools filtered by category."""
        return [self._tools[n] for n, c in self._categories.items() if c == category]

    # -------- Invocation --------

    def invoke(self, name: str, **kwargs) -> str:
        """
        Invoke a tool by name and return a string result.

        Args:
            name: Tool name.
            kwargs: Keyword arguments passed to the tool, such as path="/tmp/Token.sol".

        Returns:
            Tool execution result as a string.

        Raises:
            KeyError: Tool is not registered.
            RuntimeError: Tool execution fails.
        """
        tool = self._tools.get(name)
        if tool is None:
            msg = (
                f"Tool '{name}' is not registered. "
                f"Available tools: {list(self._tools.keys())}"
            )
            logger.error(msg)
            return msg

        logger.info("invoke tool: %s args=%s", name, kwargs)
        try:
            result = tool.invoke(kwargs)
            if not isinstance(result, str):
                result = str(result)
            return result
        except Exception as exc:
            msg = f"[ERROR] Tool '{name}' execution failed: {exc}"
            logger.exception(msg)
            return msg

    # -------- DB sync --------

    def sync_to_db(self, clear_stale: bool = False) -> List[str]:
        """
        Sync current tool metadata to the ToolDefinition database table.

        Each tool maps to one ToolDefinition record keyed by name.
        Existing names update description, schema, and category; missing names create new records.

        Args:
            clear_stale: Whether to deactivate database tools no longer present in the registry.

        Returns:
            Sync log entries.
        """
        import django
        import os
        if not django.conf.settings.configured:
            os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
            django.setup()

        from apps.tools.models import ToolDefinition

        logs: List[str] = []

        # 1. Sync currently registered tools.
        for name, tool in self._tools.items():
            category = self._categories.get(name, "other")
            schema = _tool_to_json_schema(tool)
            defaults = {
                "display_name": tool.name.replace("_", " ").title(),
                "description": tool.description or "",
                "schema_json": schema,
                "handler_path": f"apps.tools.runtime.registry:registry.invoke({name})",
                "category": category,
                "is_active": True,
            }
            obj, created = ToolDefinition.objects.update_or_create(
                name=name,
                defaults=defaults,
            )
            action = "CREATE" if created else "UPDATE"
            logs.append(f"{action} ToolDefinition: {name}")

        # 2. Optionally deactivate stale tools.
        if clear_stale:
            registered_names = set(self._tools.keys())
            stale = ToolDefinition.objects.filter(is_active=True).exclude(
                name__in=registered_names
            )
            count = stale.update(is_active=False)
            if count:
                logs.append(f"DEACTIVATE stale tools: {count}")

        logger.info("sync_to_db: %s", "; ".join(logs) if logs else "no changes")
        return logs


# ---------------------------------------------------------------
# JSON Schema generation
# ---------------------------------------------------------------

def _tool_to_json_schema(tool: BaseTool) -> Dict[str, Any]:
    """Extract JSON Schema from a LangChain BaseTool for ToolDefinition.schema_json."""
    schema: Dict[str, Any] = {
        "name": tool.name,
        "description": tool.description or "",
    }
    if hasattr(tool, "args_schema") and tool.args_schema:
        schema["parameters"] = tool.args_schema.model_json_schema()
    else:
        schema["parameters"] = {}
    return schema


# ---------------------------------------------------------------
# Global singleton and automatic registration
# ---------------------------------------------------------------

registry = ToolRegistry()


def bootstrap() -> ToolRegistry:
    """
    Discover and register all tools, then return the global registry.

    This only needs to run once from Django ready() or the first import.
    """
    # Avoid duplicate registration.
    if registry.get_all():
        return registry

    from apps.tools.runtime.file_tools import FILE_TOOLS
    from apps.tools.runtime.contract_tools import CONTRACT_TOOLS
    from apps.tools.runtime.multimodal_tools import MULTIMODAL_TOOLS
    from apps.tools.runtime.onchain_tools import ONCHAIN_TOOLS

    registry.register_all(FILE_TOOLS, category="file_io")
    registry.register_all(CONTRACT_TOOLS, category="contract")
    registry.register_all(MULTIMODAL_TOOLS, category="multimodal")
    registry.register_all(ONCHAIN_TOOLS, category="onchain")

    # Register sandbox tools. The sandbox package lives at the repo root.
    _sandbox_bootstrap()

    logger.info(
        "ToolRegistry bootstrapped: %d tools registered (%s)",
        len(registry._tools),
        registry.get_names(),
    )
    return registry


def _sandbox_bootstrap() -> None:
    """Register Foundry sandbox tools, skipping them if the sandbox module is unavailable."""
    import sys
    from pathlib import Path

    _repo_root = str(
        Path(__file__).resolve().parent.parent.parent.parent.parent.parent
    )
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)

    try:
        from sandbox.runtime import SANDBOX_TOOLS
    except ImportError as exc:
        logger.warning("sandbox tools not registered; sandbox.runtime import failed: %s", exc)
        return

    registry.register_all(SANDBOX_TOOLS, category="sandbox")


# Run bootstrap when the module loads. This is idempotent.
bootstrap()
