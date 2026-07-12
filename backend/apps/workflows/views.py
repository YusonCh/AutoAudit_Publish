from __future__ import annotations

from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import EvidenceItem, WorkflowRun, WorkflowStep
from .serializers import (
    EvidenceItemSerializer,
    WorkflowRunCreateSerializer,
    WorkflowRunListSerializer,
    WorkflowRunSerializer,
    WorkflowStepSerializer,
)
from .tasks import run_workflow


@api_view(["GET", "POST"])
def workflow_list_create(request):
    if request.method == "GET":
        try:
            limit = min(int(request.query_params.get("limit", 50)), 200)
            offset = int(request.query_params.get("offset", 0))
        except ValueError:
            limit, offset = 50, 0
        qs = WorkflowRun.objects.filter(creator=request.user).order_by("-created_at")
        total = qs.count()
        page = qs[offset : offset + limit]
        return Response({"count": total, "results": WorkflowRunListSerializer(page, many=True).data})

    ser = WorkflowRunCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    workflow = WorkflowRun.objects.create(
        creator=request.user if request.user.is_authenticated else None,
        intent=ser.validated_data["intent"],
        prompt=ser.validated_data.get("prompt", ""),
        contract_source=ser.validated_data.get("contract_source", ""),
        vuln_report=ser.validated_data.get("vuln_report", {}),
        options=ser.validated_data.get("options", {}),
        status=WorkflowRun.Status.QUEUED,
    )
    run_workflow.delay(workflow.id, request.headers.get("X-Guest-Id", ""))
    return Response(WorkflowRunSerializer(workflow).data, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def get_workflow(request, workflow_id: int):
    workflow = get_object_or_404(WorkflowRun, id=workflow_id, creator=request.user)
    return Response(WorkflowRunSerializer(workflow).data)


@api_view(["GET"])
def list_workflow_steps(request, workflow_id: int):
    workflow = get_object_or_404(WorkflowRun, id=workflow_id, creator=request.user)
    qs = WorkflowStep.objects.filter(workflow=workflow).order_by("seq")[:500]
    return Response(WorkflowStepSerializer(qs, many=True).data)


@api_view(["GET"])
def list_workflow_evidence(request, workflow_id: int):
    workflow = get_object_or_404(WorkflowRun, id=workflow_id, creator=request.user)
    qs = EvidenceItem.objects.filter(workflow=workflow).order_by("id")[:500]
    return Response(EvidenceItemSerializer(qs, many=True).data)


@api_view(["GET"])
def list_supported_patterns_view(request):
    from apps.workflows.patterns import list_supported_patterns, list_supported_vuln_classes

    return Response({
        "patterns": list_supported_patterns(),
        "vuln_classes": list_supported_vuln_classes(),
    })
