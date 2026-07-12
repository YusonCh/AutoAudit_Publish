"""
Smart-contract tools for reading, listing, and saving contracts.

Supported storage backends:
- File system: route through file paths or the file: prefix.
- Database: read through audit:id, artifact:id, or project:id references.

Each tool returns a natural-language result string for LLM consumption.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import List, Optional

from langchain_core.tools import tool

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------

_source_pattern = re.compile(
    r"^(file|audit|artifact|project):(.+)", re.IGNORECASE
)


def _parse_source(source: str) -> tuple[str, str]:
    """
    Parse the source string.

    Returns (scheme, value):
      - scheme=None, value=source   -> direct file path or raw text
      - scheme="file", value=path   -> file-system path
      - scheme="audit", value=id   → AuditJob PK
      - scheme="artifact", value=id → Artifact PK
      - scheme="project", value=id  -> Project PK, using the latest contract artifact
    """
    if not source:
        return (None, "")
    m = _source_pattern.match(source.strip())
    if m:
        return (m.group(1).lower(), m.group(2).strip())
    return (None, source.strip())


def _read_contract_from_db(source: str) -> str:
    """Read contract text from the database or file system."""
    import django
    import os
    # Ensure Django is initialized when tools are called from Celery or standalone scripts.
    if not django.conf.settings.configured:
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
        django.setup()

    scheme, value = _parse_source(source)

    # --- audit:<id> ---
    if scheme == "audit":
        from apps.audits.models import AuditJob
        try:
            job = AuditJob.objects.get(pk=int(value))
        except (ValueError, AuditJob.DoesNotExist):
            return f"[ERROR] Audit job does not exist: audit:{value}"
        if not job.input_contract or not job.input_contract.strip():
            return f"[INFO] Audit job audit:{value} has an empty input_contract"
        return job.input_contract

    # --- artifact:<id> ---
    if scheme == "artifact":
        from apps.artifacts.models import Artifact
        try:
            art = Artifact.objects.get(pk=int(value))
        except (ValueError, Artifact.DoesNotExist):
            return f"[ERROR] Artifact does not exist: artifact:{value}"
        content = art.content or ""
        if not content.strip():
            return f"[INFO] Artifact artifact:{value} ({art.name}) has empty content"
        # Prefer file content if the artifact points to the file system.
        fp = art.file_path.strip() if art.file_path else ""
        if fp and Path(fp).exists():
            try:
                return Path(fp).read_text(encoding="utf-8")
            except OSError:
                pass
        return content

    # --- project:<id>: use the latest contract artifact under the project ---
    if scheme == "project":
        from apps.artifacts.models import Artifact
        try:
            pid = int(value)
        except ValueError:
            return f"[ERROR] Invalid project ID: {value}"
        arts = Artifact.objects.filter(
            project_id=pid,
            artifact_type=Artifact.ArtifactType.CONTRACT,
        ).order_by("-created_at")
        if not arts.exists():
            return f"[INFO] Project project:{pid} has no contract artifacts"
        art = arts.first()
        content = art.content or ""
        if not content.strip():
            return f"[INFO] Latest contract artifact artifact:{art.pk} ({art.name}) in project:{pid} has empty content"
        fp = art.file_path.strip() if art.file_path else ""
        if fp and Path(fp).exists():
            try:
                return Path(fp).read_text(encoding="utf-8")
            except OSError:
                pass
        return content

    # Unknown or invalid scheme: fall back to the file system.
    path_str = value if scheme is None else source
    # First check whether it is an existing file path.
    p = Path(path_str).expanduser().resolve()
    if p.exists() and p.is_file():
        try:
            return p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return f"[ERROR] File is not UTF-8 encoded: {p}"
        except OSError as exc:
            return f"[ERROR] Failed to read file: {p}, {exc}"
    return f"[ERROR] Unrecognized source: {source} (not a file path or audit:/artifact:/project: reference)"


# ---------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------

@tool
def read_contract(source: str) -> str:
    """
    Read smart contract source code.

    The source parameter supports multiple formats:
      - file path: /tmp/Token.sol
      - explicit file path: file:/tmp/Vault.sol
      - audit job ID: audit:3, reading AuditJob.input_contract
      - artifact ID: artifact:5, reading Artifact.content
      - project ID: project:2, reading the latest contract artifact in the project

    Returns:
        Contract source code, or an error message if reading fails.
    """
    logger.info("read_contract: source=%s", source)
    return _read_contract_from_db(source)


@tool
def list_contracts(project_id: Optional[int] = None) -> str:
    """
    List available smart contracts.

    Args:
        project_id: Optional project ID filter. If omitted, all contract artifacts are listed.

    Returns:
        One contract per line in this format: artifact:<id> | <name> | project:<pid> | <created_at>
    """
    import django
    import os
    if not django.conf.settings.configured:
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
        django.setup()

    from apps.artifacts.models import Artifact

    qs = Artifact.objects.filter(artifact_type=Artifact.ArtifactType.CONTRACT)
    if project_id is not None:
        qs = qs.filter(project_id=project_id)

    qs = qs.order_by("-created_at")

    if not qs.exists():
        scope = f"project:{project_id}" if project_id else "the system"
        return f"[INFO] {scope} currently has no contract artifacts"

    lines = []
    for art in qs[:50]:
        pid = art.project_id if art.project_id else "-"
        lines.append(f"artifact:{art.pk} | {art.name} | project:{pid} | {art.created_at.strftime('%Y-%m-%d %H:%M')}")
    logger.info("list_contracts: project_id=%s -> %d results", project_id, len(lines))
    return "\n".join(lines)


@tool
def save_contract(name: str, content: str, project_id: Optional[int] = None) -> str:
    """
    Save a smart contract into the artifact library.

    Args:
        name: Contract name, such as Token.sol.
        content: Solidity source code.
        project_id: Optional linked project ID.

    Returns:
        Creation result including the artifact ID.
    """
    import django
    import os
    if not django.conf.settings.configured:
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
        django.setup()

    if not content or not content.strip():
        return "[ERROR] Contract content cannot be empty"

    from apps.artifacts.models import Artifact

    kwargs = {
        "name": name,
        "artifact_type": Artifact.ArtifactType.CONTRACT,
        "content": content,
        "size_bytes": len(content.encode("utf-8")),
    }
    if project_id is not None:
        from apps.projects.models import Project
        try:
            Project.objects.get(pk=project_id)
            kwargs["project_id"] = project_id
        except Project.DoesNotExist:
            return f"[ERROR] Project does not exist: project:{project_id}"

    art = Artifact.objects.create(**kwargs)
    logger.info("save_contract: artifact:%s name=%s project=%s", art.pk, name, project_id)
    return f"[OK] Contract saved: artifact:{art.pk} name={name}" + (
        f" project:{project_id}" if project_id else ""
    )


# ---------------------------------------------------------------
# Tool list
# ---------------------------------------------------------------

CONTRACT_TOOLS: List = [read_contract, list_contracts, save_contract]
