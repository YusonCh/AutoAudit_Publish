from __future__ import annotations

from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import GuardrailLog
from .serializers import GuardrailLogSerializer


@api_view(["GET"])
def list_logs(request):
    try:
        limit = min(int(request.query_params.get("limit", 50)), 200)
        offset = int(request.query_params.get("offset", 0))
    except ValueError:
        limit, offset = 50, 0
    qs = GuardrailLog.objects.filter(user=request.user).order_by("-created_at")
    total = qs.count()
    page = qs[offset : offset + limit]
    return Response({"count": total, "results": GuardrailLogSerializer(page, many=True).data})
