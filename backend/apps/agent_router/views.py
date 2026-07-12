from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from django.utils import timezone
import datetime

from .models import AgentDispatch, AgentRun, ReviewRequest
from .serializers import AgentDispatchRequestSerializer, AgentDispatchSerializer, AgentRunSerializer
from .service import dispatch_agent_request
from .state_machine import advance_run
from .types import DispatchRequestData


@api_view(["POST"])
def dispatch_agent(request):
    ser = AgentDispatchRequestSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    data = DispatchRequestData(**ser.validated_data)

    payload, http_status = dispatch_agent_request(data=data, user=request.user, guest_id="")
    return Response(payload, status=http_status)


@api_view(["GET"])
def list_dispatches(request):
    try:
        limit = min(int(request.query_params.get("limit", 50)), 200)
        offset = int(request.query_params.get("offset", 0))
    except ValueError:
        limit, offset = 50, 0
    qs = AgentDispatch.objects.filter(creator=request.user).order_by("-created_at")
    total = qs.count()
    page = qs[offset : offset + limit]
    return Response({"count": total, "results": AgentDispatchSerializer(page, many=True).data})


@api_view(["GET"])
def get_dispatch(request, dispatch_id: int):
    dispatch = AgentDispatch.objects.get(id=dispatch_id, creator=request.user)
    return Response(AgentDispatchSerializer(dispatch).data)


@api_view(["GET"])
def list_runs(request):
    try:
        limit = min(int(request.query_params.get("limit", 50)), 200)
        offset = int(request.query_params.get("offset", 0))
    except ValueError:
        limit, offset = 50, 0
    qs = AgentRun.objects.filter(creator=request.user).order_by("-created_at")
    total = qs.count()
    page = qs[offset : offset + limit]
    return Response({"count": total, "results": AgentRunSerializer(page, many=True).data})


@api_view(["GET"])
def get_run(request, run_id: int):
    run = AgentRun.objects.get(id=run_id, creator=request.user)
    return Response(AgentRunSerializer(run).data)


# ── Human-in-the-Loop ───────────────────────────────

@api_view(["POST"])
def pause_run(request, run_id: int):
    """Pause Agent run by creating a review request and waiting for human confirmation"""
    run = AgentRun.objects.get(id=run_id, creator=request.user)
    if run.status not in {AgentRun.Status.RUNNING, AgentRun.Status.DISPATCHED}:
        return Response(
            {"detail": f"Cannot pause run in status {run.status}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    advance_run(
        run,
        status=AgentRun.Status.WAITING_INPUT,
        message="Run paused for manual review.",
        node="human_review",
    )

    review = ReviewRequest.objects.create(
        agent_run=run,
        review_type=ReviewRequest.ReviewType.MANUAL_PAUSE,
        title="Manual Pause",
        summary=request.data.get("reason", "Paused by user"),
        context={"phase": run.current_phase, "node": run.current_node},
        expires_at=timezone.now() + datetime.timedelta(hours=24),
    )

    return Response(
        {"run_id": run.id, "review_id": review.id, "status": run.status},
        status=status.HTTP_200_OK,
    )


@api_view(["POST"])
def resume_run(request, run_id: int):
    """Resume Agent run"""
    run = AgentRun.objects.get(id=run_id, creator=request.user)
    if run.status != AgentRun.Status.WAITING_INPUT:
        return Response(
            {"detail": f"Run is not waiting for input (status={run.status})"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    advance_run(
        run,
        status=AgentRun.Status.RUNNING,
        message="Run resumed by user.",
        node="human_review:resume",
    )

    # Mark pending review requests as approved
    ReviewRequest.objects.filter(
        agent_run=run,
        status=ReviewRequest.Status.PENDING,
        review_type=ReviewRequest.ReviewType.MANUAL_PAUSE,
    ).update(status=ReviewRequest.Status.APPROVED)

    return Response(
        {"run_id": run.id, "status": run.status},
        status=status.HTTP_200_OK,
    )


@api_view(["POST"])
def approve_review(request, review_id: int):
    """Approve review request"""
    review = ReviewRequest.objects.get(id=review_id)
    if review.status != ReviewRequest.Status.PENDING:
        return Response(
            {"detail": f"Review already {review.status}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    review.status = ReviewRequest.Status.APPROVED
    review.reviewer = request.user
    review.reviewer_note = request.data.get("note", "Approved")
    review.resolved_at = timezone.now()
    review.save()

    # Sync AgentRun state
    run = review.agent_run
    if run.status == AgentRun.Status.WAITING_INPUT:
        advance_run(
            run,
            status=AgentRun.Status.RUNNING,
            message=f"Review #{review.id} approved by user.",
            node="human_review:approved",
        )

    return Response(
        {"review_id": review.id, "status": review.status, "run_status": run.status},
        status=status.HTTP_200_OK,
    )


@api_view(["POST"])
def reject_review(request, review_id: int):
    """Reject review request"""
    review = ReviewRequest.objects.get(id=review_id)
    if review.status != ReviewRequest.Status.PENDING:
        return Response(
            {"detail": f"Review already {review.status}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    review.status = ReviewRequest.Status.REJECTED
    review.reviewer = request.user
    review.reviewer_note = request.data.get("note", "Rejected")
    review.resolved_at = timezone.now()
    review.save()

    # Sync AgentRun state
    run = review.agent_run
    advance_run(
        run,
        status=AgentRun.Status.CANCELLED,
        message=f"Review #{review.id} rejected by user: {review.reviewer_note[:200]}",
        node="human_review:rejected",
    )

    return Response(
        {"review_id": review.id, "status": review.status, "run_status": run.status},
        status=status.HTTP_200_OK,
    )


@api_view(["GET"])
def list_reviews(request):
    """List review requests, filterable by status"""
    qs = ReviewRequest.objects.filter(
        agent_run__creator=request.user,
    ).select_related("agent_run").order_by("-created_at")

    filter_status = request.query_params.get("status")
    if filter_status:
        qs = qs.filter(status=filter_status)
    else:
        qs = qs.filter(status=ReviewRequest.Status.PENDING)

    data = [
        {
            "id": r.id,
            "run_id": r.agent_run_id,
            "review_type": r.review_type,
            "status": r.status,
            "title": r.title,
            "summary": r.summary,
            "context": r.context,
            "reviewer_note": r.reviewer_note,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            "created_at": r.created_at.isoformat(),
        }
        for r in qs[:100]
    ]
    return Response(data)


@api_view(["GET"])
def get_review(request, review_id: int):
    """Review detail"""
    review = ReviewRequest.objects.select_related("agent_run").get(
        id=review_id, agent_run__creator=request.user,
    )
    data = {
        "id": review.id,
        "run_id": review.agent_run_id,
        "run_status": review.agent_run.status,
        "run_phase": review.agent_run.current_phase,
        "run_progress": review.agent_run.progress,
        "review_type": review.review_type,
        "status": review.status,
        "title": review.title,
        "summary": review.summary,
        "context": review.context,
        "reviewer_note": review.reviewer_note,
        "expires_at": review.expires_at.isoformat() if review.expires_at else None,
        "resolved_at": review.resolved_at.isoformat() if review.resolved_at else None,
        "created_at": review.created_at.isoformat(),
    }
    return Response(data)
