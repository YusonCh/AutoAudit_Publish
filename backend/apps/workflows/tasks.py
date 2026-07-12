from __future__ import annotations

import logging

from celery import shared_task

from .models import WorkflowRun
from .services import AdaptiveWorkflowService

logger = logging.getLogger(__name__)


@shared_task(bind=True, max_retries=0)
def run_workflow(self, workflow_id: int, guest_id: str = "") -> None:
    try:
        workflow = WorkflowRun.objects.select_related("creator").get(id=workflow_id)
    except WorkflowRun.DoesNotExist:
        logger.warning("Workflow %s does not exist; skipping.", workflow_id)
        return

    AdaptiveWorkflowService().run(
        workflow,
        user=workflow.creator,
        guest_id=guest_id,
    )
