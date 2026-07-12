from __future__ import annotations

from django.urls import path
from .models import AlertEvent
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_alerts(request):
    """List alert events.

    Regular signed-in users can read basic alert fields. Staff users also receive
    failed-channel and metadata fields for troubleshooting.
    """
    qs = AlertEvent.objects.all().order_by("-created_at")[:200]
    data = [
        {
            "id": e.id,
            "event_type": e.event_type,
            "level": e.level,
            "title": e.title,
            "message": e.message[:400],
            "agent_run_id": e.agent_run_id,
            "channels_sent": e.channels_sent,
            "created_at": e.created_at.isoformat(),
            **(
                {
                    "channels_failed": e.channels_failed,
                    "metadata": e.metadata,
                    "supervisor_review_id": e.supervisor_review_id,
                    "guardrail_log_id": e.guardrail_log_id,
                }
                if request.user.is_staff
                else {}
            ),
        }
        for e in qs
    ]
    return Response(data)


urlpatterns = [
    path("", list_alerts, name="alerts-list"),
]
