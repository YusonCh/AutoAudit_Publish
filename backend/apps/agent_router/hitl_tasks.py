"""
Human-in-the-Loop Timeout自动处理。

Celery beat periodically scans expired ReviewRequest records,
marks them EXPIRED, and updates AgentRun status.
"""

from __future__ import annotations

import logging

from celery import shared_task
from django.utils import timezone

logger = logging.getLogger("autoaudit.hitl")


@shared_task(name="hitl_expire_reviews")
def expire_stale_reviews() -> dict:
    """
    Periodically scan expired review requests.
    - Timeout → EXPIRED
    - AgentRun WAITING_INPUT → CANCELLED
    """
    from .models import AgentRun, ReviewRequest

    now = timezone.now()
    expired = ReviewRequest.objects.filter(
        status=ReviewRequest.Status.PENDING,
        expires_at__isnull=False,
        expires_at__lt=now,
    )

    count = expired.count()
    if not count:
        return {"expired": 0}

    for review in expired.select_related("agent_run"):
        review.status = ReviewRequest.Status.EXPIRED
        review.save(update_fields=["status"])

        run = review.agent_run
        if run.status == AgentRun.Status.WAITING_INPUT:
            run.status = AgentRun.Status.CANCELLED
            run.finished_at = now
            run.error_message = f"Review #{review.pk} expired (timeout)"
            run.save(update_fields=["status", "finished_at", "error_message"])

            from .state_machine import append_run_step
            append_run_step(
                run,
                status=AgentRun.Status.CANCELLED,
                phase=run.current_phase,
                node="hitl_timeout",
                message=f"Review #{review.pk} auto-expired after timeout.",
            )

            logger.info(
                "HITL: review %d expired for run %d, run cancelled",
                review.pk, run.pk,
            )

    return {"expired": count}
