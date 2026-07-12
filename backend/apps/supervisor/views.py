from __future__ import annotations

from django.db.models import Count, Q
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import SupervisorReview
from .serializers import SupervisorReviewSerializer, SupervisorSummarySerializer


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_reviews(request):
    """List supervisor review records, filterable by run_id, verdict, and severity."""
    qs = SupervisorReview.objects.select_related("agent_run").all()

    run_id = request.query_params.get("run_id")
    if run_id:
        qs = qs.filter(agent_run_id=int(run_id))

    verdict = request.query_params.get("verdict")
    if verdict:
        qs = qs.filter(verdict=verdict)

    severity = request.query_params.get("severity")
    if severity:
        qs = qs.filter(severity=severity)

    qs = qs.order_by("-created_at")[:200]
    serializer = SupervisorReviewSerializer(qs, many=True)
    return Response(serializer.data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def get_review(request, review_id: int):
    """Get a single supervisor review detail."""
    try:
        review = SupervisorReview.objects.select_related("agent_run").get(pk=review_id)
    except SupervisorReview.DoesNotExist:
        return Response(
            {"detail": "Review not found."}, status=status.HTTP_404_NOT_FOUND
        )
    serializer = SupervisorReviewSerializer(review)
    return Response(serializer.data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def run_summary(request, run_id: int):
    """Get supervisor summary for an AgentRun."""
    reviews = SupervisorReview.objects.filter(agent_run_id=run_id)

    if not reviews.exists():
        return Response(
            {
                "run_id": run_id,
                "total_reviews": 0,
                "pass_count": 0,
                "warn_count": 0,
                "block_count": 0,
                "latest_verdict": "pass",
                "latest_severity": "low",
                "latest_summary": "No reviews yet",
                "has_blocks": False,
            }
        )

    latest = reviews.first()
    data = {
        "run_id": run_id,
        "total_reviews": reviews.count(),
        "pass_count": reviews.filter(verdict=SupervisorReview.Verdict.PASS).count(),
        "warn_count": reviews.filter(verdict=SupervisorReview.Verdict.WARN).count(),
        "block_count": reviews.filter(verdict=SupervisorReview.Verdict.BLOCK).count(),
        "latest_verdict": latest.verdict,
        "latest_severity": latest.severity,
        "latest_summary": latest.summary,
        "has_blocks": reviews.filter(verdict=SupervisorReview.Verdict.BLOCK).exists(),
    }
    serializer = SupervisorSummarySerializer(data)
    return Response(serializer.initial_data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def dashboard(request):
    """Supervisor dashboard: global overview."""
    total = SupervisorReview.objects.count()
    by_verdict = dict(
        SupervisorReview.objects.values("verdict")
        .annotate(cnt=Count("id"))
        .values_list("verdict", "cnt")
    )
    by_severity = dict(
        SupervisorReview.objects.values("severity")
        .annotate(cnt=Count("id"))
        .values_list("severity", "cnt")
    )
    recent_blocks = (
        SupervisorReview.objects.filter(
            verdict__in=[SupervisorReview.Verdict.BLOCK, SupervisorReview.Verdict.WARN]
        )
        .select_related("agent_run")
        .order_by("-created_at")[:10]
    )

    return Response(
        {
            "total_reviews": total,
            "by_verdict": by_verdict,
            "by_severity": by_severity,
            "recent_warnings": SupervisorReviewSerializer(recent_blocks, many=True).data,
        }
    )
