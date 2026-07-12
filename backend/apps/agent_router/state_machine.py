from __future__ import annotations

import logging
from typing import Any

from django.db.models import Max
from django.utils import timezone

from .models import AgentRun, AgentRunStep

logger = logging.getLogger("autoaudit.supervisor")


def append_run_step(
    run: AgentRun,
    *,
    status: str = "",
    phase: str = "",
    node: str = "",
    message: str = "",
    payload: dict[str, Any] | None = None,
) -> AgentRunStep:
    last_seq = run.steps.aggregate(max_seq=Max("seq")).get("max_seq") or 0
    return AgentRunStep.objects.create(
        run=run,
        seq=last_seq + 1,
        status=status or run.status,
        phase=phase or run.current_phase,
        node=node or run.current_node,
        message=message,
        payload_json=payload or {},
    )


def advance_run(
    run: AgentRun,
    *,
    status: str | None = None,
    phase: str | None = None,
    node: str | None = None,
    progress: int | None = None,
    selected_workflow: str | None = None,
    validated_workflow: str | None = None,
    error_type: str = "",
    error_message: str = "",
    state_snapshot: dict[str, Any] | None = None,
    message: str = "",
    payload: dict[str, Any] | None = None,
) -> AgentRun:
    update_fields = ["updated_at"]

    if status is not None:
        run.status = status
        update_fields.append("status")
        if status == AgentRun.Status.RUNNING and run.started_at is None:
            run.started_at = timezone.now()
            update_fields.append("started_at")
        if status in {
            AgentRun.Status.SUCCEEDED,
            AgentRun.Status.REJECTED,
            AgentRun.Status.FAILED,
            AgentRun.Status.CANCELLED,
        }:
            run.finished_at = timezone.now()
            update_fields.append("finished_at")
    if phase is not None:
        run.current_phase = phase
        update_fields.append("current_phase")
    if node is not None:
        run.current_node = node
        update_fields.append("current_node")
    if progress is not None:
        run.progress = max(0, min(int(progress), 100))
        update_fields.append("progress")
    if selected_workflow is not None:
        run.selected_workflow = selected_workflow
        update_fields.append("selected_workflow")
    if validated_workflow is not None:
        run.validated_workflow = validated_workflow
        update_fields.append("validated_workflow")
    if error_type or error_message:
        run.error_type = error_type
        run.error_message = error_message
        update_fields.extend(["error_type", "error_message"])
    if state_snapshot is not None:
        run.state_snapshot = state_snapshot
        update_fields.append("state_snapshot")

    run.save(update_fields=update_fields)
    step = append_run_step(
        run,
        status=run.status,
        phase=run.current_phase,
        node=run.current_node,
        message=message,
        payload=payload,
    )

    # Supervisor hook: side-channel review.
    _supervisor_review(run, step=step, state_snapshot=state_snapshot)

    return run


def workflow_phase(workflow: str) -> str:
    if workflow == "audit_workflow":
        return AgentRun.Phase.AUDIT
    if workflow == "generation_workflow":
        return AgentRun.Phase.GENERATION
    if workflow == "fix_workflow":
        return AgentRun.Phase.FIX
    return AgentRun.Phase.DISPATCH


def sync_run_for_job(
    *,
    job_type: str,
    job_id: int,
    status: str,
    message: str,
    node: str = "",
    payload: dict[str, Any] | None = None,
) -> None:
    query = {
        "audit": {"audit_job_id": job_id},
        "generation": {"generation_job_id": job_id},
        "fix": {"fix_job_id": job_id},
    }.get(job_type)
    if not query:
        return

    phase = {
        "audit": AgentRun.Phase.AUDIT,
        "generation": AgentRun.Phase.GENERATION,
        "fix": AgentRun.Phase.FIX,
    }[job_type]

    for run in AgentRun.objects.filter(**query):
        advance_run(
            run,
            status=status,
            phase=AgentRun.Phase.COMPLETED if status == AgentRun.Status.SUCCEEDED else phase,
            node=node,
            progress=100 if status == AgentRun.Status.SUCCEEDED else run.progress,
            message=message,
            payload=payload,
            state_snapshot=(payload or {}).get("state_snapshot"),
            error_type=(payload or {}).get("error_type", "") if status == AgentRun.Status.FAILED else "",
            error_message=(payload or {}).get("error_message", "") if status == AgentRun.Status.FAILED else "",
        )


# ---------------------------------------------------------------------------
# Supervisor hook (internal)
# ---------------------------------------------------------------------------

def _supervisor_review(
    run: AgentRun,
    *,
    step=None,
    state_snapshot: dict | None = None,
) -> None:
    """
    Run side-channel supervision on each state transition.
    On failure, log only and keep the main flow running in observation mode.
    """
    try:
        from apps.supervisor.service import supervisor_review

        supervisor_review(
            run,
            step=step,
            state_snapshot=state_snapshot,
            mode="observation",
        )
    except ImportError:
        pass  # supervisor app not installed
    except Exception:
        logger.warning(
            "Supervisor review failed for run %s phase %s",
            run.pk,
            run.current_phase,
            exc_info=True,
        )
