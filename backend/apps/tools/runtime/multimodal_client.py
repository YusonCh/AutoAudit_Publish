"""Client helpers for invoking multimodal extraction tools through the MCP ToolRegistry."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from apps.tools.runtime import registry


def extract_contract_mcp(
    *,
    file_path: str = "",
    repo_url: str = "",
    branch: str = "",
    contract_path: str = "",
) -> dict[str, Any]:
    """
    Invoke the registered multimodal extraction tools and return a JSON dict.

    Routes based on input:
    - file_path → extract_contract_from_upload
    - repo_url  → extract_contract_from_repo

    Args:
        file_path: Local file path to extract from (.sol, .pdf, .png, .md, etc.)
        repo_url: Git repository URL to clone and scan
        branch: Optional branch/tag for repo extraction
        contract_path: Optional subdirectory for repo extraction

    Returns:
        {
            success: bool,
            contract_source: str | list[dict],
            extraction_method: str,
            error: str | null,
            ...repo-specific fields
        }
    """
    if repo_url.strip():
        kwargs: dict[str, Any] = {"repo_url": repo_url.strip()}
        if branch.strip():
            kwargs["branch"] = branch.strip()
        if contract_path.strip():
            kwargs["contract_path"] = contract_path.strip()
        raw = registry.invoke("extract_contract_from_repo", **kwargs)
        try:
            return json.loads(raw)
        except Exception:
            return {"success": False, "contracts": [], "error": f"Non-JSON response: {raw[:200]}"}

    if file_path.strip():
        path = Path(file_path.strip()).expanduser().resolve()
        if not path.exists():
            return {
                "success": False,
                "contract_source": "",
                "extraction_method": "",
                "error": f"File does not exist: {path}",
            }
        raw = registry.invoke("extract_contract_from_upload", file_path=str(path))
        try:
            return json.loads(raw)
        except Exception:
            return {"success": False, "contract_source": "", "error": f"Non-JSON response: {raw[:200]}"}

    return {
        "success": False,
        "contract_source": "",
        "error": "No file_path or repo_url provided",
    }


def is_multimodal_input(user_input: str) -> bool:
    """
    Detect whether the user input is NOT plain Solidity text but a file path / URL
    that requires multimodal extraction first.

    Returns True if input looks like:
    - Existing file path
    - Git repo URL (github.com, gitlab.com, git@, ends-with .git)
    - HTTP URL pointing to a supported file type
    """
    text = user_input.strip()
    if not text:
        return False

    # 1. Existing file path
    path = Path(text).expanduser()
    if path.exists() and path.is_file():
        return True

    # 2. Git repo URL
    if (
        "github.com" in text
        or "gitlab.com" in text
        or (text.startswith("git@") and text.endswith(".git"))
        or text.endswith(".git")
    ):
        return True

    # 3. File path with supported extension (may not exist yet)
    if path.suffix.lower() in {".pdf", ".png", ".jpg", ".jpeg", ".md", ".docx", ".rst", ".adoc"}:
        return True

    return False


def is_plain_solidity(text: str) -> bool:
    """Quick check whether the text already contains Solidity code."""
    t = text.strip()
    return bool(
        "pragma solidity" in t
        or "contract " in t
        or "interface " in t
        or "library " in t
    )