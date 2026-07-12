from __future__ import annotations

from django.shortcuts import get_object_or_404
from rest_framework.decorators import api_view
from rest_framework.response import Response

from apps.audits.models import AuditJob

from .models import DebateRoom
from .serializers import DebateRoomSerializer


@api_view(["GET"])
def get_audit_debate(request, audit_job_id: int):
    audit_job = get_object_or_404(AuditJob, id=audit_job_id, creator=request.user)
    room = get_object_or_404(DebateRoom, audit_job=audit_job)
    return Response(DebateRoomSerializer(room).data)


@api_view(["GET"])
def list_debates(request):
    try:
        limit = min(int(request.query_params.get("limit", 50)), 200)
        offset = int(request.query_params.get("offset", 0))
    except ValueError:
        limit, offset = 50, 0
    qs = DebateRoom.objects.filter(audit_job__creator=request.user).order_by("-created_at")
    total = qs.count()
    page = qs[offset : offset + limit]
    return Response({"count": total, "results": DebateRoomSerializer(page, many=True).data})
