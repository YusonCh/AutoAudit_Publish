"""
Vulnerability fix views: job CRUD plus event queries, requiring authentication.
"""

from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from apps.audits.models import AuditJob

from .models import FixEvent, FixJob
from .serializers import FixEventSerializer, FixJobCreateSerializer, FixJobSerializer
from .targeting import is_fixable_audit_job
from .tasks import run_fix_job
from apps.audits.views import _gen_contract_id, _make_summary


@api_view(["GET", "POST"])
def fix_list_create(request):
    if request.method == "GET":
        try:
            limit = min(int(request.query_params.get("limit", 50)), 200)
            offset = int(request.query_params.get("offset", 0))
        except ValueError:
            limit, offset = 50, 0
        qs = FixJob.objects.filter(creator=request.user).order_by("-created_at")
        total = qs.count()
        page = qs[offset : offset + limit]
        return Response({
            "count": total,
            "results": FixJobSerializer(page, many=True).data,
        })

    ser = FixJobCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)

    original_contract = ser.validated_data.get("original_contract") or ""
    vuln_report = ser.validated_data.get("vuln_report", {})
    audit_job_id = ser.validated_data.get("audit_job_id")
    output_mode = ser.validated_data.get("output_mode", "patch")

    if not audit_job_id:
        return Response(
            {"detail": "Select an audit job before creating a fix job. Fix only supports targets from system audit reports."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    # If audit_job_id is provided, extract the contract code and vulnerability report from it.
    audit_job = None
    try:
        audit_job = AuditJob.objects.get(id=audit_job_id, creator=request.user)
    except AuditJob.DoesNotExist:
        return Response({"detail": "Audit job does not exist"}, status=status.HTTP_404_NOT_FOUND)

    if not is_fixable_audit_job(audit_job):
        return Response(
            {"detail": "This job is an internal validation job from generation/fix workflows and cannot be a Fix target. Select a top-level audit job created from the audit page."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not original_contract:
        original_contract = audit_job.input_contract
    if not vuln_report:
        events = audit_job.events.filter(source="agent").order_by("seq")
        for ev in events:
            if ev.payload_json and "vuln_hypothesis" in ev.payload_json:
                vuln_report = ev.payload_json
                break

    cid = audit_job.contract_id if (audit_job and audit_job.contract_id) else _gen_contract_id(request.user)
    cs = audit_job.contract_summary if (audit_job and audit_job.contract_summary) else _make_summary(original_contract)

    job = FixJob.objects.create(
        creator=request.user,
        audit_job=audit_job,
        original_contract=original_contract,
        vuln_report=vuln_report or {},
        output_mode=output_mode,
        status=FixJob.Status.QUEUED,
        contract_id=cid,
        contract_summary=cs,
    )

    FixEvent.objects.create(
        job=job, seq=1, level="info", source="system",
        message="Fix job created",
        payload_json={"audit_job_id": audit_job_id},
    )
    run_fix_job.delay(job.id)
    return Response({"job_id": job.id}, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def get_fix(request, job_id: int):
    job = FixJob.objects.get(id=job_id, creator=request.user)
    return Response(FixJobSerializer(job).data)


@api_view(["GET"])
def list_fix_events(request, job_id: int):
    job = FixJob.objects.get(id=job_id, creator=request.user)
    qs = FixEvent.objects.filter(job=job).order_by("seq")[:500]
    return Response(FixEventSerializer(qs, many=True).data)
