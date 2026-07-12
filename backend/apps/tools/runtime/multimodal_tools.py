"""
Multimodal MCP tools for extracting Solidity contract content from screenshots,
PDFs, audit documents, contract repositories, and uploaded files.

Each tool is an independent LangChain @tool, so agents can choose when to call it.
The extracted result can feed directly into the read_contract → auditor_node → RAG → Sandbox flow.

Optional dependencies; missing packages return friendly errors:
    - OCR:     pip install pytesseract Pillow  +  brew install tesseract
    - PDF:     pip install PyPDF2 pdfplumber
    - DOCX:    pip install python-docx
    - Git:     git CLI installed on the system
    - LLM:     reuses apps.iam.llm_service.invoke_llm for vision understanding
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import tempfile
import subprocess
from pathlib import Path
from typing import List, Optional

from langchain_core.tools import tool

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------
# Constants
# ---------------------------------------------------------------

# Supported contract file extensions.
SOLIDITY_EXTENSIONS = {".sol"}
CONFIG_EXTENSIONS = {".toml", ".json", ".yaml", ".yml"}
SUPPORTED_UPLOAD_EXTS = {".sol", ".txt", ".pdf", ".png", ".jpg", ".jpeg",
                         ".md", ".docx", ".rst", ".adoc"}

# ---------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------

def _extract_solidity_from_text(text: str) -> str:
    """Extract Solidity contract snippets from arbitrary text."""
    extracted: list[str] = []
    text = _normalize_solidity_ocr_text(text)

    # 1. First look for fenced code blocks.
    fence_pattern = re.compile(
        r"```(?:solidity|sol|js|javascript)?\s*\n(.*?)```",
        re.DOTALL | re.IGNORECASE,
    )
    for match in fence_pattern.finditer(text):
        block = match.group(1).strip()
        if "contract " in block or "pragma " in block:
            extracted.append(block)

    # 2. If no fenced block is found, scan the entire text.
    if not extracted:
        lines = text.split("\n")
        in_contract = False
        buf: list[str] = []
        brace_depth = 0

        for line in lines:
            if not in_contract:
                # Detect Solidity marker lines.
                if re.match(r"^\s*(pragma\s+solidity|contract\s+\w+|interface\s+\w+|library\s+\w+|abstract\s+contract)", line):
                    in_contract = True
                    buf = [line]
                    brace_depth = line.count("{") - line.count("}")
                    if brace_depth <= 0:
                        # Single-line definition; capture it directly.
                        extracted.append(line)
                        in_contract = False
                        buf = []
            else:
                buf.append(line)
                brace_depth += line.count("{") - line.count("}")
                if brace_depth <= 0:
                    extracted.append("\n".join(buf))
                    in_contract = False
                    buf = []

    result = "\n\n".join(extracted)
    if not result.strip():
        # Fallback: return first 4000 chars if nothing matched
        result = text[:4000]
    elif "SPDX-License-Identifier" not in result:
        spdx = re.search(r"^\s*//\s*SPDX-License-Identifier:\s*[^\n]+", text, re.MULTILINE)
        if spdx:
            result = f"{spdx.group(0).strip()}\n{result}"
    return result.strip()


def _normalize_solidity_ocr_text(text: str) -> str:
    """Fix common OCR substitutions that break Solidity syntax."""
    if not text:
        return ""

    value = (
        text.replace("“", '"')
        .replace("”", '"')
        .replace("‘", "'")
        .replace("’", "'")
        .replace("；", ";")
    )
    value = re.sub(r"pragma\s+solidity\s+\*", "pragma solidity ^", value)
    value = re.sub(r"pragma\s+solidity\s+~", "pragma solidity ^", value)
    value = re.sub(r"(?<=[><=!])\s*@", " 0", value)
    value = re.sub(r"\b@\b", "0", value)
    value = re.sub(r"SPDX-License-Identifier:\s*MIT\s*pragma", "SPDX-License-Identifier: MIT\npragma", value)
    return value


def _is_git_repo_url(url: str) -> bool:
    """Return whether the value looks like a Git repository URL."""
    return bool(
        re.match(r"^(https?://|git@).*\.git$", url.strip()) or
        "github.com" in url or "gitlab.com" in url
    )


def _clone_repo_shallow(repo_url: str, target_dir: str, branch: str = "") -> bool:
    """Shallow-clone a repository with depth=1 and return whether it succeeded."""
    try:
        cmd = ["git", "clone", "--depth", "1"]
        if branch:
            cmd.extend(["-b", branch])
        cmd.extend([repo_url, target_dir])
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            cwd="/tmp",
        )
        return result.returncode == 0
    except Exception as exc:
        logger.error("Failed to clone repo %s: %s", repo_url, exc)
        return False


def _ocr_image_with_tesseract_cli(path: Path) -> str:
    """Run the system tesseract binary when Python OCR packages are unavailable."""
    try:
        result = subprocess.run(
            ["tesseract", str(path), "stdout", "--psm", "6"],
            capture_output=True,
            text=True,
            timeout=45,
        )
    except FileNotFoundError:
        logger.info("tesseract CLI not installed, skipping CLI OCR")
        return ""
    except Exception as exc:
        logger.warning("tesseract CLI failed for %s: %s", path.name, exc)
        return ""

    if result.returncode != 0:
        logger.warning("tesseract CLI returned %s for %s: %s", result.returncode, path.name, result.stderr[:300])
        return ""
    return result.stdout or ""


def _collect_sol_files(directory: str, max_files: int = 50) -> List[dict]:
    """Recursively collect .sol files under a directory."""
    files: List[dict] = []
    root = Path(directory)
    for sol_file in root.rglob("*.sol"):
        if len(files) >= max_files:
            break
        # Exclude node_modules and .git.
        if "node_modules" in sol_file.parts or ".git" in sol_file.parts:
            continue
        try:
            content = sol_file.read_text(encoding="utf-8", errors="replace")
            files.append({
                "path": str(sol_file.relative_to(root)),
                "name": sol_file.name,
                "size": len(content),
                "content": content,
            })
        except OSError:
            continue
    return files


# ---------------------------------------------------------------
# Tool 1: Extract contracts from screenshots/images (OCR + LLM Vision)
# ---------------------------------------------------------------

@tool
def extract_contract_from_image(
    image_path: str,
    use_llm_vision: bool = True,
) -> str:
    """
    Extract Solidity smart contract code from a screenshot or image file.

    Supports two strategies:
    1. OCR (pytesseract) — for screenshots with clean code text.
    2. LLM Vision — passes the image to a multimodal LLM for understanding,
       useful when the OCR output is noisy or the screenshot includes UI elements.

    Args:
        image_path: Path to the image file (PNG, JPG, JPEG).
        use_llm_vision: Whether to use LLM vision for extraction. Defaults to True.

    Returns:
        JSON string containing:
        - success: bool
        - contract_source: str — extracted Solidity source code
        - extraction_method: "ocr" | "llm_vision" | "ocr+llm"
        - raw_ocr_text: str | null
        - error: str | null
    """
    path = Path(image_path).expanduser().resolve()
    if not path.exists():
        return json.dumps(
            {"success": False, "contract_source": "", "extraction_method": None,
             "error": f"Image file does not exist: {path}"},
            ensure_ascii=False,
        )

    ext = path.suffix.lower()
    if ext not in (".png", ".jpg", ".jpeg"):
        return json.dumps(
            {"success": False, "contract_source": "", "extraction_method": None,
             "error": f"Unsupported image format: {ext}. Supported: .png, .jpg, .jpeg"},
            ensure_ascii=False,
        )

    ocr_text = ""
    extraction_method = "llm_vision"

    # Step 1: Try OCR
    try:
        import PIL.Image
        img = PIL.Image.open(path)
        try:
            import pytesseract
            ocr_text = pytesseract.image_to_string(img)
            logger.info("OCR extracted %d chars from %s", len(ocr_text), path.name)
        except ImportError:
            logger.info("pytesseract not installed, skipping OCR")
    except ImportError:
        logger.info("PIL not installed, skipping OCR")
    except Exception as exc:
        logger.warning("OCR failed for %s: %s", path.name, exc)

    if not ocr_text.strip():
        ocr_text = _ocr_image_with_tesseract_cli(path)
        if ocr_text.strip():
            logger.info("tesseract CLI extracted %d chars from %s", len(ocr_text), path.name)

    # If OCR produced usable Solidity text, prefer it
    extracted_contract = _extract_solidity_from_text(ocr_text)
    if extracted_contract and "contract " in extracted_contract:
        return json.dumps(
            {
                "success": True,
                "contract_source": extracted_contract,
                "extraction_method": "ocr",
                "raw_ocr_text": ocr_text[:2000],
                "error": None,
            },
            ensure_ascii=False,
        )

    # Step 2: LLM Vision (if requested)
    if use_llm_vision:
        try:
            import base64 as b64
            with open(path, "rb") as f:
                img_b64 = b64.b64encode(f.read()).decode("utf-8")

            from langchain_core.messages import HumanMessage, SystemMessage

            system_prompt = (
                "You are a smart contract extraction assistant. "
                "Extract the COMPLETE Solidity smart contract source code from the image. "
                "Return ONLY the Solidity code, no explanation, no markdown fences. "
                "If there are multiple contracts, return all of them. "
                "If no Solidity code is visible, return 'NO_CONTRACT_FOUND'."
            )

            user_content: list = [
                {"type": "text", "text": ocr_text if ocr_text else "Extract all Solidity code from this image."},
                {"type": "image_url", "image_url": {"url": f"data:image/{ext[1:]};base64,{img_b64}"}},
            ]

            messages = [
                SystemMessage(content=system_prompt),
                HumanMessage(content=user_content),
            ]

            from apps.iam.llm_service import invoke_llm
            response = invoke_llm(
                app="sandbox",
                workflow="multimodal_extract",
                node="extract_image",
                messages=messages,
                user=None,
                guest_id="",
                temperature=0.1,
                max_tokens=4000,
            )

            llm_text = (response.content or "").strip()
            if llm_text and "NO_CONTRACT_FOUND" not in llm_text:
                cleaned = _extract_solidity_from_text(llm_text)
                extraction_method = "ocr+llm" if ocr_text else "llm_vision"
                return json.dumps(
                    {
                        "success": True,
                        "contract_source": cleaned or llm_text[:8000],
                        "extraction_method": extraction_method,
                        "raw_ocr_text": ocr_text[:2000] if ocr_text else None,
                        "error": None,
                    },
                    ensure_ascii=False,
                )

        except ImportError:
            logger.warning("LLM service not available for vision extraction")
        except Exception as exc:
            logger.error("LLM vision extraction failed: %s", exc)

    # Fallback: return OCR raw text as-is
    if ocr_text.strip():
        return json.dumps(
            {
                "success": True,
                "contract_source": ocr_text.strip(),
                "extraction_method": "ocr",
                "raw_ocr_text": ocr_text[:2000],
                "error": "LLM vision unavailable, returning raw OCR output",
            },
            ensure_ascii=False,
        )

    return json.dumps(
        {"success": False, "contract_source": "", "extraction_method": None,
         "error": "No contract code extracted from image. Try a clearer screenshot or enable LLM vision."},
        ensure_ascii=False,
    )


# ---------------------------------------------------------------
# Tool 2: 从 PDF 中提取合约
# ---------------------------------------------------------------

@tool
def extract_contract_from_pdf(pdf_path: str, pages: str = "all") -> str:
    """
    Extract Solidity smart contract code from a PDF file (audit report, whitepaper, etc).

    Uses PyPDF2 for text extraction (fallback to pdfplumber if available).

    Args:
        pdf_path: Path to the PDF file.
        pages: Page range in format "all", "1-5", "1,3,5". Defaults to "all".

    Returns:
        JSON string containing:
        - success: bool
        - contract_source: str — extracted Solidity code
        - total_pages: int
        - pages_scanned: int
        - error: str | null
    """
    path = Path(pdf_path).expanduser().resolve()
    if not path.exists():
        return json.dumps(
            {"success": False, "contract_source": "", "total_pages": 0,
             "pages_scanned": 0, "error": f"PDF file does not exist: {path}"},
            ensure_ascii=False,
        )

    if path.suffix.lower() != ".pdf":
        return json.dumps(
            {"success": False, "contract_source": "", "total_pages": 0,
             "pages_scanned": 0, "error": f"Not a PDF file: {path}"},
            ensure_ascii=False,
        )

    full_text = ""
    total_pages = 0

    # Try pdfplumber first (better text extraction)
    try:
        import pdfplumber
        with pdfplumber.open(str(path)) as pdf:
            total_pages = len(pdf.pages)
            page_indices = _parse_page_range(pages, total_pages)
            for idx in page_indices:
                page = pdf.pages[idx]
                text = page.extract_text()
                if text:
                    full_text += text + "\n"
        if full_text.strip():
            contract = _extract_solidity_from_text(full_text)
            return json.dumps(
                {
                    "success": bool(contract),
                    "contract_source": contract,
                    "total_pages": total_pages,
                    "pages_scanned": len(page_indices),
                    "error": None if contract else "No Solidity code found in PDF text",
                },
                ensure_ascii=False,
            )
    except ImportError:
        logger.info("pdfplumber not installed, trying PyPDF2")
    except Exception as exc:
        logger.warning("pdfplumber extraction failed: %s", exc)

    # Fallback: PyPDF2
    try:
        from PyPDF2 import PdfReader
        reader = PdfReader(str(path))
        total_pages = len(reader.pages)
        page_indices = _parse_page_range(pages, total_pages)
        for idx in page_indices:
            page = reader.pages[idx]
            text = page.extract_text()
            if text:
                full_text += text + "\n"
    except ImportError:
        return json.dumps(
            {"success": False, "contract_source": "", "total_pages": 0,
             "pages_scanned": 0,
             "error": "PDF extraction requires PyPDF2 or pdfplumber. Install: pip install PyPDF2 pdfplumber"},
            ensure_ascii=False,
        )
    except Exception as exc:
        return json.dumps(
            {"success": False, "contract_source": "", "total_pages": 0,
             "pages_scanned": 0, "error": f"PDF read failed: {exc}"},
            ensure_ascii=False,
        )

    contract = _extract_solidity_from_text(full_text)
    return json.dumps(
        {
            "success": bool(contract),
            "contract_source": contract,
            "total_pages": total_pages,
            "pages_scanned": len(page_indices),
            "error": None if contract else "No Solidity code found in PDF text",
        },
        ensure_ascii=False,
    )


def _parse_page_range(pages_spec: str, total_pages: int) -> list[int]:
    """Parse a page range string."""
    spec = pages_spec.strip().lower()
    if spec == "all":
        return list(range(total_pages))
    indices: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                for i in range(int(start) - 1, min(int(end), total_pages)):
                    indices.add(i)
            except ValueError:
                continue
        else:
            try:
                idx = int(part) - 1
                if 0 <= idx < total_pages:
                    indices.add(idx)
            except ValueError:
                continue
    return sorted(indices)


# ---------------------------------------------------------------
# Tool 3: Extract contracts from audit documents (Markdown, DOCX, RST, AsciiDoc)
# ---------------------------------------------------------------

@tool
def extract_contract_from_audit_doc(doc_path: str) -> str:
    """
    Extract Solidity code from an audit document (Markdown, DOCX, RST, AsciiDoc).

    Handles:
    - Markdown (.md) — direct text read
    - DOCX (.docx) — python-docx paragraph extraction
    - RST (.rst) / AsciiDoc (.adoc) — direct text read

    Args:
        doc_path: Path to the audit documentation file.

    Returns:
        JSON string containing:
        - success: bool
        - contract_source: str — extracted Solidity code
        - doc_type: str
        - error: str | null
    """
    path = Path(doc_path).expanduser().resolve()
    if not path.exists():
        return json.dumps(
            {"success": False, "contract_source": "", "doc_type": "",
             "error": f"Document does not exist: {path}"},
            ensure_ascii=False,
        )

    ext = path.suffix.lower()
    doc_type = ext.lstrip(".")
    full_text = ""

    if ext == ".docx":
        try:
            from docx import Document
            doc = Document(str(path))
            paragraphs = [p.text for p in doc.paragraphs if p.text.strip()]
            full_text = "\n".join(paragraphs)
        except ImportError:
            return json.dumps(
                {"success": False, "contract_source": "", "doc_type": "docx",
                 "error": "python-docx not installed. Install: pip install python-docx"},
                ensure_ascii=False,
            )
        except Exception as exc:
            return json.dumps(
                {"success": False, "contract_source": "", "doc_type": "docx",
                 "error": f"DOCX read failed: {exc}"},
                ensure_ascii=False,
            )
    elif ext in (".md", ".rst", ".adoc", ".txt", ".markdown"):
        try:
            full_text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return json.dumps(
                {"success": False, "contract_source": "", "doc_type": doc_type,
                 "error": f"Read failed: {exc}"},
                ensure_ascii=False,
            )
    else:
        return json.dumps(
            {"success": False, "contract_source": "", "doc_type": doc_type,
             "error": f"Unsupported document type: {ext}. Supported: .md, .docx, .rst, .adoc, .txt"},
            ensure_ascii=False,
        )

    contract = _extract_solidity_from_text(full_text)
    return json.dumps(
        {
            "success": bool(contract),
            "contract_source": contract,
            "doc_type": doc_type,
            "error": None if contract else "No Solidity code found in document",
        },
        ensure_ascii=False,
    )


# ---------------------------------------------------------------
# Tool 4: Extract contracts from a Git contract repository
# ---------------------------------------------------------------

@tool
def extract_contract_from_repo(
    repo_url: str,
    branch: str = "",
    contract_path: str = "",
    max_files: int = 20,
) -> str:
    """
    Clone a smart contract Git repository (shallow) and extract Solidity files.

    Supports GitHub, GitLab, and generic Git URLs.

    Args:
        repo_url: Git repository URL (https://github.com/user/repo.git or https://github.com/user/repo).
        branch: Optional branch/tag name. Defaults to the repo default branch.
        contract_path: Optional subdirectory to scan (e.g., "contracts/src/").
        max_files: Maximum number of .sol files to extract (1-50). Defaults to 20.

    Returns:
        JSON string containing:
        - success: bool
        - contracts: [{path, name, size, content}] — list of extracted .sol files
        - repo_url: str
        - branch: str
        - total_files: int
        - extracted_files: int
        - error: str | null
    """
    if not _is_git_repo_url(repo_url):
        return json.dumps(
            {"success": False, "contracts": [], "repo_url": repo_url,
             "branch": "", "total_files": 0, "extracted_files": 0,
             "error": f"Invalid Git repo URL: {repo_url}. Expected format: https://github.com/user/repo.git"},
            ensure_ascii=False,
        )

    max_files = max(1, min(max_files, 50))

    with tempfile.TemporaryDirectory(prefix="audit_repo_") as tmpdir:
        ok = _clone_repo_shallow(repo_url, tmpdir, branch)
        if not ok:
            return json.dumps(
                {"success": False, "contracts": [], "repo_url": repo_url,
                 "branch": branch, "total_files": 0, "extracted_files": 0,
                 "error": f"Failed to clone repository: {repo_url}. Check URL, branch name, and network access."},
                ensure_ascii=False,
            )

        # Determine detected branch
        try:
            detected_branch = subprocess.run(
                ["git", "-C", tmpdir, "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True, text=True, timeout=10,
            ).stdout.strip()
        except Exception:
            detected_branch = branch or "unknown"

        scan_dir = tmpdir
        if contract_path.strip():
            scan_dir = str(Path(tmpdir) / contract_path.strip().lstrip("/"))
            if not Path(scan_dir).is_dir():
                scan_dir = tmpdir

        sol_files = _collect_sol_files(scan_dir, max_files)

        return json.dumps(
            {
                "success": len(sol_files) > 0,
                "contracts": sol_files,
                "repo_url": repo_url,
                "branch": detected_branch,
                "total_files": len(sol_files),
                "extracted_files": len(sol_files),
                "error": None if sol_files else "No .sol files found in the repository",
            },
            ensure_ascii=False,
        )


# ---------------------------------------------------------------
# Tool 5: Universal contract extraction from uploaded files
# ---------------------------------------------------------------

@tool
def extract_contract_from_upload(file_path: str) -> str:
    """
    Universal contract extraction from any supported file upload.

    Automatically detects the file type and applies the appropriate extraction strategy:
    - .sol / .txt → direct read
    - .png / .jpg / .jpeg → OCR + LLM vision
    - .pdf → PDF text extraction
    - .md / .docx / .rst / .adoc → document extraction
    - .json → parse and look for "source" / "code" / "contract" fields

    This is the recommended tool for handling user file uploads through the platform.

    Args:
        file_path: Path to the uploaded file.

    Returns:
        JSON string containing:
        - success: bool
        - contract_source: str — extracted Solidity code
        - file_type: str — detected file extension
        - extraction_method: str — which method was used
        - error: str | null
    """
    path = Path(file_path).expanduser().resolve()
    if not path.exists():
        return json.dumps(
            {"success": False, "contract_source": "", "file_type": "",
             "extraction_method": "", "error": f"File does not exist: {path}"},
            ensure_ascii=False,
        )

    ext = path.suffix.lower()
    if ext not in SUPPORTED_UPLOAD_EXTS:
        return json.dumps(
            {"success": False, "contract_source": "", "file_type": ext,
             "extraction_method": "",
             "error": f"Unsupported file type: {ext}. Supported: {', '.join(sorted(SUPPORTED_UPLOAD_EXTS))}"},
            ensure_ascii=False,
        )

    # .sol / .txt → direct read
    if ext in (".sol", ".txt"):
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            return json.dumps(
                {"success": True, "contract_source": content,
                 "file_type": ext, "extraction_method": "direct_read", "error": None},
                ensure_ascii=False,
            )
        except OSError as exc:
            return json.dumps(
                {"success": False, "contract_source": "", "file_type": ext,
                 "extraction_method": "direct_read", "error": f"Read failed: {exc}"},
                ensure_ascii=False,
            )

    # .png / .jpg / .jpeg → OCR + LLM vision
    if ext in (".png", ".jpg", ".jpeg"):
        result_json = extract_contract_from_image.invoke({"image_path": str(path), "use_llm_vision": True})
        result = json.loads(result_json)
        result.update({
            "file_type": ext,
            "extraction_method": result.get("extraction_method", "image"),
        })
        return json.dumps(result, ensure_ascii=False)

    # .pdf → PDF extraction
    if ext == ".pdf":
        result_json = extract_contract_from_pdf.invoke({"pdf_path": str(path), "pages": "all"})
        result = json.loads(result_json)
        result.update({
            "file_type": ext,
            "extraction_method": "pdf",
            "contract_source": result.get("contract_source", ""),
        })
        return json.dumps(result, ensure_ascii=False)

    # .md / .docx / .rst / .adoc → document extraction
    if ext in (".md", ".docx", ".rst", ".adoc"):
        result_json = extract_contract_from_audit_doc.invoke({"doc_path": str(path)})
        result = json.loads(result_json)
        result.update({
            "file_type": ext,
            "extraction_method": f"doc:{result.get('doc_type', ext)}",
            "contract_source": result.get("contract_source", ""),
        })
        return json.dumps(result, ensure_ascii=False)

    # .json → parse for contract fields
    if ext == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            # Recursive key search for common contract fields
            source = _find_contract_in_json(data)
            return json.dumps(
                {"success": bool(source), "contract_source": source or "",
                 "file_type": "json", "extraction_method": "json_parse",
                 "error": None if source else "No contract source found in JSON"},
                ensure_ascii=False,
            )
        except Exception as exc:
            return json.dumps(
                {"success": False, "contract_source": "", "file_type": "json",
                 "extraction_method": "json_parse", "error": f"JSON parse failed: {exc}"},
                ensure_ascii=False,
            )

    return json.dumps(
        {"success": False, "contract_source": "", "file_type": ext,
         "extraction_method": "unknown", "error": "Unsupported file type"},
        ensure_ascii=False,
    )


def _find_contract_in_json(data, depth: int = 0) -> str:
    """Recursively search JSON data for contract source code."""
    if depth > 5:
        return ""
    if isinstance(data, str):
        if "contract " in data or "pragma " in data:
            return _extract_solidity_from_text(data)
        return ""
    if isinstance(data, dict):
        for key in ("source", "code", "contract", "contractSource", "solidity", "content", "body", "text"):
            if key in data and isinstance(data[key], str):
                result = _find_contract_in_json(data[key], depth + 1)
                if result:
                    return result
        # Then scan all values
        for val in data.values():
            result = _find_contract_in_json(val, depth + 1)
            if result:
                return result
    if isinstance(data, list):
        for item in data:
            result = _find_contract_in_json(item, depth + 1)
            if result:
                return result
    return ""


# ---------------------------------------------------------------
# Tool 6: Batch extraction with multi-file routing
# ---------------------------------------------------------------

@tool
def batch_extract_contracts(file_paths: str) -> str:
    """
    Batch-extract Solidity contracts from multiple files.

    Each file is auto-routed to the appropriate extraction tool based on its extension.
    Accepts a comma-separated list of file paths.

    Args:
        file_paths: Comma-separated file paths (e.g., "/tmp/a.sol,/tmp/report.pdf,/tmp/screenshot.png").

    Returns:
        JSON string containing:
        - success: bool
        - results: [{file_path, success, contract_source, file_type, extraction_method, error}]
        - total_files: int
        - extracted_files: int
        - all_contracts_combined: str — concatenated all extracted contracts
    """
    paths = [p.strip() for p in file_paths.split(",") if p.strip()]
    if not paths:
        return json.dumps(
            {"success": False, "results": [], "total_files": 0,
             "extracted_files": 0, "all_contracts_combined": "",
             "error": "No file paths provided"},
            ensure_ascii=False,
        )

    results: list = []
    extracted_sources: list = []

    for fp in paths:
        try:
            result_str = extract_contract_from_upload.invoke({"file_path": fp})
            result = json.loads(result_str)
            results.append({
                "file_path": fp,
                "success": result.get("success", False),
                "contract_source": result.get("contract_source", ""),
                "file_type": result.get("file_type", ""),
                "extraction_method": result.get("extraction_method", ""),
                "error": result.get("error"),
            })
            if result.get("success") and result.get("contract_source"):
                extracted_sources.append(
                    f"// === {Path(fp).name} ===\n{result['contract_source']}"
                )
        except Exception as exc:
            results.append({
                "file_path": fp,
                "success": False,
                "contract_source": "",
                "file_type": "",
                "extraction_method": "",
                "error": str(exc),
            })

    return json.dumps(
        {
            "success": any(r["success"] for r in results),
            "results": results,
            "total_files": len(results),
            "extracted_files": sum(1 for r in results if r["success"] and r["contract_source"]),
            "all_contracts_combined": "\n\n".join(extracted_sources),
            "error": None,
        },
        ensure_ascii=False,
        indent=2,
    )


# ---------------------------------------------------------------
# Tool list
# ---------------------------------------------------------------

MULTIMODAL_TOOLS = [
    extract_contract_from_image,
    extract_contract_from_pdf,
    extract_contract_from_audit_doc,
    extract_contract_from_repo,
    extract_contract_from_upload,
    batch_extract_contracts,
]
