"""
File I/O toolset: read, write, list, and delete files.

Each tool is an independent LangChain @tool that can be bound to an LLM or called manually inside nodes.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List

from langchain_core.tools import tool

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------

@tool
def read_file(path: str) -> str:
    """
    Read the full contents of a file at the specified path.

    Args:
        path: Absolute or relative file path, such as /tmp/Token.sol or ./contracts/Vault.sol.

    Returns:
        Full text content, or an error message if the file cannot be read.
    """
    p = Path(path).expanduser().resolve()
    if not p.exists():
        return f"[ERROR] File does not exist: {p}"
    if not p.is_file():
        return f"[ERROR] Path is not a file: {p}"
    try:
        content = p.read_text(encoding="utf-8")
        if not content.strip():
            return f"[INFO] File is empty: {p}"
        logger.info("read_file: %s (%d chars)", p, len(content))
        return content
    except UnicodeDecodeError:
        return f"[ERROR] File is not UTF-8 encoded: {p}"
    except PermissionError:
        return f"[ERROR] No read permission: {p}"
    except OSError as exc:
        return f"[ERROR] Failed to read file: {p}, {exc}"


@tool
def write_file(path: str, content: str) -> str:
    """
    Write content to the specified file path and create parent directories automatically.

    Args:
        path: Absolute or relative file path.
        content: Text content to write.

    Returns:
        Operation result message.
    """
    p = Path(path).expanduser().resolve()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        size = len(content.encode("utf-8"))
        logger.info("write_file: %s (%d bytes)", p, size)
        return f"[OK] File written: {p} ({size} bytes)"
    except PermissionError:
        return f"[ERROR] No write permission: {p}"
    except OSError as exc:
        return f"[ERROR] Failed to write file: {p}, {exc}"


@tool
def list_files(directory: str, pattern: str = "*") -> str:
    """
    List files in a directory.

    Args:
        directory: Absolute or relative directory path.
        pattern: Glob pattern. Defaults to "*" for all files. For example, "*.sol" lists Solidity files only.

    Returns:
        Matching file paths sorted by name, one per line.
    """
    p = Path(directory).expanduser().resolve()
    if not p.exists():
        return f"[ERROR] Directory does not exist: {p}"
    if not p.is_dir():
        return f"[ERROR] Path is not a directory: {p}"
    try:
        files = sorted(
            [str(f.resolve()) for f in p.glob(pattern) if f.is_file()]
        )
        if not files:
            return f"[INFO] No files matching '{pattern}' in directory: {p}"
        logger.info("list_files: %s pattern=%s -> %d files", p, pattern, len(files))
        return "\n".join(files)
    except PermissionError:
        return f"[ERROR] No directory read permission: {p}"
    except OSError as exc:
        return f"[ERROR] Failed to list directory: {p}, {exc}"


@tool
def delete_file(path: str) -> str:
    """
    Delete the file at the specified path.

    Args:
        path: File path to delete.

    Returns:
        Operation result message.
    """
    p = Path(path).expanduser().resolve()
    if not p.exists():
        return f"[INFO] File does not exist; nothing to delete: {p}"
    if not p.is_file():
        return f"[ERROR] Path is not a file; delete refused: {p}"
    try:
        p.unlink()
        logger.info("delete_file: %s", p)
        return f"[OK] File deleted: {p}"
    except PermissionError:
        return f"[ERROR] No delete permission: {p}"
    except OSError as exc:
        return f"[ERROR] Failed to delete file: {p}, {exc}"


# ---------------------------------------------------------------
# Tool list for registry autodiscovery
# ---------------------------------------------------------------

FILE_TOOLS: List = [read_file, write_file, list_files, delete_file]
