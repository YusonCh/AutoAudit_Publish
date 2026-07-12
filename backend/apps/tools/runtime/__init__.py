"""
apps.tools.runtime — 运行时工具层。

对外暴露:
    registry    全局 ToolRegistry 单例（已自动 bootstrap）
    bootstrap() Manual触发工具注册
    File tools: read_file, write_file, list_files, delete_file
    Contract tools: read_contract, list_contracts, save_contract
"""

from apps.tools.runtime.registry import bootstrap, registry
from apps.tools.runtime.file_tools import delete_file, list_files, read_file, write_file
from apps.tools.runtime.contract_tools import list_contracts, read_contract, save_contract

__all__ = [
    "registry",
    "bootstrap",
    "read_file",
    "write_file",
    "list_files",
    "delete_file",
    "read_contract",
    "list_contracts",
    "save_contract",
]
