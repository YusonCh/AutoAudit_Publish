"""
Contract generation views: job CRUD plus event queries, requiring authentication.
"""

from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import GenerationEvent, GenerationJob
from .serializers import (
    GenerationEventSerializer,
    GenerationJobCreateSerializer,
    GenerationJobSerializer,
)
from .tasks import run_generation_job
from apps.audits.views import _gen_contract_id, _make_summary


@api_view(["GET", "POST"])
def generation_list_create(request):
    if request.method == "GET":
        try:
            limit = min(int(request.query_params.get("limit", 50)), 200)
            offset = int(request.query_params.get("offset", 0))
        except ValueError:
            limit, offset = 50, 0
        qs = GenerationJob.objects.filter(creator=request.user).order_by("-created_at")
        total = qs.count()
        page = qs[offset : offset + limit]
        return Response({
            "count": total,
            "results": GenerationJobSerializer(page, many=True).data,
        })

    ser = GenerationJobCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)

    pattern_id = ser.validated_data.get("pattern_id", "")
    mode = ser.validated_data.get("mode", "draft")

    job = GenerationJob.objects.create(
        creator=request.user,
        input_description=ser.validated_data["input_description"],
        pattern_id=pattern_id,
        output_mode=mode,
        support_status="unknown",
        status=GenerationJob.Status.QUEUED,
        contract_id=_gen_contract_id(request.user),
        contract_summary=ser.validated_data["input_description"][:30].strip(),
    )

    GenerationEvent.objects.create(
        job=job, seq=1, level="info", source="system",
        message="Generation job created",
        payload_json={"input_length": len(job.input_description)},
    )
    run_generation_job.delay(job.id)
    return Response({"job_id": job.id}, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def get_generation(request, job_id: int):
    job = GenerationJob.objects.get(id=job_id, creator=request.user)
    return Response(GenerationJobSerializer(job).data)


@api_view(["GET"])
def list_events(request, job_id: int):
    job = GenerationJob.objects.get(id=job_id, creator=request.user)
    qs = GenerationEvent.objects.filter(job=job).order_by("seq")[:500]
    return Response(GenerationEventSerializer(qs, many=True).data)
