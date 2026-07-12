from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import string
import tempfile
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.db.models import Count
from django.utils import timezone
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import api_view, parser_classes
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.response import Response

from .models import AuditEvent, AuditJob
from .serializers import AuditEventSerializer, AuditJobCreateSerializer, AuditJobSerializer
from .tasks import run_audit_job
from apps.tools.runtime import registry


def _top_level_audit_queryset(request):
    qs = AuditJob.objects.filter(creator=request.user)
    include_embedded = str(request.query_params.get("include_embedded", "")).strip().lower()
    if include_embedded not in {"1", "true", "yes", "on"}:
        qs = qs.filter(source_type="")
    return qs


def _gen_contract_id(user) -> str:
    uid = getattr(user, "id", 1)
    suffix = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
    return f"{uid}-{suffix}"


def _make_summary(contract: str) -> str:
    import re
    m = re.search(r'contract\s+(\w+)', contract)
    if not m:
        return "contract"
    name = m.group(1).split("_")[0]
    return name if name else "contract"


@api_view(["GET", "POST"])
def audit_list_create(request):
    if request.method == "GET":
        try:
            limit = min(int(request.query_params.get("limit", 50)), 200)
            offset = int(request.query_params.get("offset", 0))
        except ValueError:
            limit, offset = 50, 0
        qs = _top_level_audit_queryset(request).order_by("-created_at")
        total = qs.count()
        page = qs[offset : offset + limit]
        return Response({"count": total, "results": AuditJobSerializer(page, many=True).data})

    ser = AuditJobCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    job = AuditJob.objects.create(
        creator=request.user,
        mode=ser.validated_data["mode"],
        model_id=ser.validated_data.get("model_id", ""),
        input_contract=ser.validated_data["input_contract"],
        status=AuditJob.Status.QUEUED,
        contract_id=_gen_contract_id(request.user),
        contract_summary=_make_summary(ser.validated_data["input_contract"]),
    )

    AuditEvent.objects.create(
        job=job,
        seq=1,
        level="info",
        source="system",
        message="Audit job created",
        payload_json={"mode": job.mode, "model_id": job.model_id},
    )
    run_audit_job.delay(job.id)
    if job.mode == "deep" and (
        getattr(settings, "DEBUG", False)
        or os.environ.get("AUTOAUDIT_SANDBOX_CONSOLE_PRINT", "").strip().lower()
        in ("1", "true", "yes", "on")
    ):
        print(
            "[AutoAudit] job_id=%s queued in deep mode; Foundry/Docker runs inside the Celery worker, "
            "not this Django terminal. View logs with: docker logs -f autoaudit-worker_sandbox-1; "
            "or set AUTOAUDIT_SANDBOX_CONSOLE_PRINT=1 to show sandbox prints in the worker."
            % (job.id,),
            flush=True,
        )
    return Response({"job_id": job.id}, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def audit_stats(request):
    qs = _top_level_audit_queryset(request)
    total = qs.count()
    agg = qs.values("status").annotate(c=Count("id"))
    by_status = {row["status"]: row["c"] for row in agg}
    since = timezone.now() - timedelta(days=7)
    last_7_days = qs.filter(created_at__gte=since).count()
    return Response({"total": total, "by_status": by_status, "last_7_days": last_7_days})


@api_view(["GET", "DELETE"])
def get_audit(request, job_id: int):
    job = get_object_or_404(AuditJob, id=job_id, creator=request.user)
    if request.method == "DELETE":
        job.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    return Response(AuditJobSerializer(job).data)


@api_view(["GET"])
def list_events(request, job_id: int):
    job = get_object_or_404(AuditJob, id=job_id, creator=request.user)
    qs = AuditEvent.objects.filter(job=job).order_by("seq")[:500]
    return Response(AuditEventSerializer(qs, many=True).data)


@api_view(["POST"])
def request_manual_review(request, job_id: int):
    """Create a Human-in-the-Loop review request for an audit-backed AgentRun."""
    from apps.agent_router.models import AgentRun, ReviewRequest
    from apps.agent_router.state_machine import advance_run

    job = get_object_or_404(AuditJob, id=job_id, creator=request.user)
    run = (
        AgentRun.objects.filter(audit_job=job, creator=request.user)
        .order_by("-updated_at", "-id")
        .first()
    )
    if run is None:
        return Response(
            {
                "detail": (
                    "This audit was not created through an Agent run, so a formal "
                    "review request cannot be attached. Use manual review guidance "
                    "or start an Agent workflow for auditable approvals."
                ),
                "audit_job_id": job.id,
            },
            status=status.HTTP_409_CONFLICT,
        )

    review_type = request.data.get("review_type") or ReviewRequest.ReviewType.GATE_NEEDS_REVIEW
    allowed_types = {choice[0] for choice in ReviewRequest.ReviewType.choices}
    if review_type not in allowed_types:
        return Response(
            {"detail": f"Unsupported review_type: {review_type}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    existing = (
        ReviewRequest.objects.filter(
            agent_run=run,
            status=ReviewRequest.Status.PENDING,
            review_type=review_type,
        )
        .order_by("-created_at")
        .first()
    )
    if existing is not None:
        return Response(
            {
                "review_id": existing.id,
                "run_id": run.id,
                "status": existing.status,
                "reused": True,
            },
            status=status.HTTP_200_OK,
        )

    reason = request.data.get("reason") or "Audit report requires human review."
    context = request.data.get("context") if isinstance(request.data.get("context"), dict) else {}
    context.update(
        {
            "audit_job_id": job.id,
            "audit_status": job.status,
            "gate_status": job.gate_status,
            "gate_summary": job.gate_summary or {},
        }
    )

    if run.status in {AgentRun.Status.RUNNING, AgentRun.Status.DISPATCHED, AgentRun.Status.DISPATCHING}:
        advance_run(
            run,
            status=AgentRun.Status.WAITING_INPUT,
            message="Audit paused for manual review.",
            node="human_review:audit_gate",
            payload={"audit_job_id": job.id, "review_type": review_type},
        )

    review = ReviewRequest.objects.create(
        agent_run=run,
        review_type=review_type,
        title=request.data.get("title") or "Audit Manual Review",
        summary=reason,
        context=context,
        expires_at=timezone.now() + timedelta(hours=24),
    )
    return Response(
        {
            "review_id": review.id,
            "run_id": run.id,
            "status": review.status,
            "reused": False,
        },
        status=status.HTTP_201_CREATED,
    )


# ---------------------------------------------------------------
# Solidity compile API used by frontend MetaMask deployment.
# ---------------------------------------------------------------

MAX_COMPILE_SOURCE_CHARS = 500_000


def _safe_contract_filename(contract_name: str) -> str:
    return "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in contract_name) or "Contract"


def _is_safe_compiler_version(compiler_version: str) -> bool:
    return bool(re.fullmatch(r"(?:solc:)?\d+\.\d+\.\d+", compiler_version))


def _extract_forge_error(stdout: str, stderr: str) -> str:
    text = "\n".join(part for part in (stdout, stderr) if part).strip()
    if not text:
        return "forge build failed without output."
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    lines = [line.rstrip() for line in text.splitlines()]
    interesting = [
        line
        for line in lines
        if any(
            marker in line.lower()
            for marker in (
                "error",
                "warning",
                "parsererror",
                "typeerror",
                "declarationerror",
                "compilation failed",
            )
        )
    ]
    selected = interesting or lines[-20:]
    return "\n".join(selected)[-4000:]


def _artifact_bytecode(artifact: dict) -> str:
    bytecode = artifact.get("bytecode")
    if isinstance(bytecode, str):
        return bytecode
    if isinstance(bytecode, dict):
        obj = bytecode.get("object")
        if isinstance(obj, str):
            return obj

    evm = artifact.get("evm")
    if isinstance(evm, dict):
        nested = evm.get("bytecode")
        if isinstance(nested, dict):
            obj = nested.get("object")
            if isinstance(obj, str):
                return obj
    return ""


def _find_contract_artifact(out_dir: Path, contract_name: str) -> tuple[Path | None, list[str]]:
    candidates: list[str] = []
    if not out_dir.exists():
        return None, candidates

    for path in sorted(out_dir.glob("**/*.json")):
        if path.name.endswith(".metadata.json"):
            continue
        rel = str(path.relative_to(out_dir))
        candidates.append(rel)
        if path.stem == contract_name:
            return path, candidates

    for path in sorted(out_dir.glob("**/*.json")):
        if path.name.endswith(".metadata.json"):
            continue
        try:
            artifact = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        artifact_contract_name = artifact.get("contractName") or artifact.get("contract_name")
        if artifact_contract_name == contract_name:
            return path, candidates

    return None, candidates


def _compile_with_forge(source: str, contract_name: str, compiler_version: str) -> dict:
    forge = shutil.which("forge")
    if not forge:
        return {
            "success": False,
            "abi": [],
            "bytecode": "",
            "error": "Foundry forge is not installed or not available on PATH.",
        }

    foundry_compiler_version = compiler_version.removeprefix("solc:")
    filename = f"{_safe_contract_filename(contract_name)}.sol"
    with tempfile.TemporaryDirectory(prefix="autoaudit_compile_") as tmp:
        root = Path(tmp)
        src_dir = root / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / filename).write_text(source, encoding="utf-8")
        (root / "foundry.toml").write_text(
            "[profile.default]\n"
            "src = 'src'\n"
            "out = 'out'\n"
            "libs = ['lib']\n"
            f"solc_version = '{foundry_compiler_version}'\n"
            "optimizer = true\n"
            "optimizer_runs = 200\n",
            encoding="utf-8",
        )

        try:
            proc = subprocess.run(
                [forge, "build", "--force", "--root", str(root)],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "abi": [],
                "bytecode": "",
                "error": "Compilation timed out after 60 seconds.",
            }
        except OSError as exc:
            return {
                "success": False,
                "abi": [],
                "bytecode": "",
                "error": f"Failed to run forge build: {exc}",
            }

        if proc.returncode != 0:
            return {
                "success": False,
                "abi": [],
                "bytecode": "",
                "error": _extract_forge_error(proc.stdout, proc.stderr),
            }

        artifact_path, artifact_candidates = _find_contract_artifact(root / "out", contract_name)
        if artifact_path is None:
            return {
                "success": False,
                "abi": [],
                "bytecode": "",
                "error": (
                    f"Compilation succeeded, but artifact for contract '{contract_name}' was not found. "
                    f"Available artifacts: {', '.join(artifact_candidates[:20]) or 'none'}"
                ),
            }

        try:
            artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {
                "success": False,
                "abi": [],
                "bytecode": "",
                "error": f"Failed to read compiler artifact: {exc}",
            }

        abi = artifact.get("abi")
        bytecode = _artifact_bytecode(artifact)
        if not isinstance(abi, list) or not bytecode:
            return {
                "success": False,
                "abi": abi if isinstance(abi, list) else [],
                "bytecode": bytecode,
                "error": "Compiler artifact did not include ABI and bytecode.",
            }

        if not bytecode.startswith("0x"):
            bytecode = f"0x{bytecode}"
        return {
            "success": True,
            "abi": abi,
            "bytecode": bytecode,
            "contract_name": contract_name,
            "compiler_version": compiler_version,
        }


@api_view(["POST"])
def compile_contract(request):
    """
    Compile Solidity source for browser-side deployment.

    Request JSON body: { source, contract_name, compiler_version? }
    Response: { success, abi, bytecode, error? }
    """
    source = str(request.data.get("source", "") or "")
    contract_name = str(request.data.get("contract_name", "") or "").strip()
    compiler_version = str(request.data.get("compiler_version", "") or "0.8.20").strip()

    if not source.strip():
        return Response(
            {"success": False, "abi": [], "bytecode": "", "error": "source is required"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if len(source) > MAX_COMPILE_SOURCE_CHARS:
        return Response(
            {
                "success": False,
                "abi": [],
                "bytecode": "",
                "error": f"source exceeds {MAX_COMPILE_SOURCE_CHARS} characters",
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    if not contract_name:
        return Response(
            {"success": False, "abi": [], "bytecode": "", "error": "contract_name is required"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if not all(ch.isalnum() or ch == "_" for ch in contract_name):
        return Response(
            {"success": False, "abi": [], "bytecode": "", "error": "contract_name is invalid"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if not compiler_version:
        compiler_version = "0.8.20"
    if not _is_safe_compiler_version(compiler_version):
        return Response(
            {
                "success": False,
                "abi": [],
                "bytecode": "",
                "error": "compiler_version must look like 0.8.20 or solc:0.8.20",
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    data = _compile_with_forge(source, contract_name, compiler_version)
    return Response(data, status=status.HTTP_200_OK if data.get("success") else status.HTTP_422_UNPROCESSABLE_ENTITY)


# ---------------------------------------------------------------
# Multimodal contract extraction API.
# ---------------------------------------------------------------

SUPPORTED_UPLOAD_EXTS = {".sol", ".txt", ".pdf", ".png", ".jpg", ".jpeg",
                         ".md", ".docx", ".rst", ".adoc"}


@api_view(["POST"])
@parser_classes([MultiPartParser, FormParser])
def upload_multimodal(request):
    """
    Receive multi-format uploads and call the multimodal MCP tool to extract Solidity contract source.

    Supported: .sol, .txt, .pdf, .png, .jpg, .jpeg, .md, .docx, .rst, .adoc

    Request: multipart/form-data, field name "file"
    Response: { success, contract_source, file_type, extraction_method, error }
    """
    file = request.FILES.get("file")
    if not file:
        return Response(
            {"success": False, "contract_source": "", "extraction_method": "",
             "error": "No file provided. Use multipart field 'file'."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    ext = os.path.splitext(file.name)[1].lower()
    if ext not in SUPPORTED_UPLOAD_EXTS:
        return Response(
            {"success": False, "contract_source": "", "file_type": ext,
             "extraction_method": "",
             "error": f"Unsupported file type: {ext}. Supported: {', '.join(sorted(SUPPORTED_UPLOAD_EXTS))}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    # Save the uploaded file to a temporary path.
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as f:
        for chunk in file.chunks():
            f.write(chunk)
        tmp_path = f.name

    try:
        result_str = registry.invoke("extract_contract_from_upload", file_path=tmp_path)
        data = json.loads(result_str)
    except Exception as exc:
        data = {"success": False, "contract_source": "", "extraction_method": "",
                "error": f"Extraction failed: {exc}"}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    return Response(data, status=status.HTTP_200_OK if data.get("success") else status.HTTP_422_UNPROCESSABLE_ENTITY)


@api_view(["POST"])
def extract_from_repo(request):
    """
    Extract Solidity contracts from a Git repository URL.

    Request JSON body: { repo_url, branch?, contract_path?, max_files? }
    Response: { success, contracts: [{path, name, size, content}], repo_url, branch, ... }
    """
    repo_url = request.data.get("repo_url", "").strip()
    if not repo_url:
        return Response(
            {"success": False, "contracts": [], "error": "repo_url is required"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    branch = request.data.get("branch", "").strip()
    contract_path = request.data.get("contract_path", "").strip()
    max_files = int(request.data.get("max_files", 20))

    try:
        result_str = registry.invoke(
            "extract_contract_from_repo",
            repo_url=repo_url,
            branch=branch,
            contract_path=contract_path,
            max_files=max_files,
        )
        data = json.loads(result_str)
    except Exception as exc:
        data = {"success": False, "contracts": [], "error": f"Repo extraction failed: {exc}"}

    return Response(data, status=status.HTTP_200_OK if data.get("success") else status.HTTP_422_UNPROCESSABLE_ENTITY)
