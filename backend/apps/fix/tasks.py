"""
Vulnerability fix Celery async task.
"""

from __future__ import annotations

import logging

from celery import shared_task
from django.utils import timezone

from .models import FixEvent, FixJob

logger = logging.getLogger(__name__)


@shared_task(bind=True, max_retries=0)
def run_fix_job(self, job_id: int):
    """Run vulnerability fix pipeline asynchronously"""
    try:
        job = FixJob.objects.get(id=job_id)
    except FixJob.DoesNotExist:
        return

    job.status = FixJob.Status.RUNNING
    job.started_at = timezone.now()
    job.save(update_fields=["status", "started_at"])
    try:
        from apps.agent_router.models import AgentRun
        from apps.agent_router.state_machine import sync_run_for_job

        sync_run_for_job(
            job_type="fix",
            job_id=job.id,
            status=AgentRun.Status.RUNNING,
            message="Fix workflow started.",
            node="analyze_vuln",
            payload={},
        )
    except Exception as sync_error:
        logger.warning("Failed to sync AgentRun for fix start: %s", sync_error)

    seq = 2
    FixEvent.objects.create(
        job=job, seq=seq, level="info", source="system",
        message="Fix pipeline started",
    )
    seq += 1

    try:
        from .flow import run_fix
        vuln_report = job.vuln_report if isinstance(job.vuln_report, dict) else {}
        result = run_fix(
            job.original_contract, vuln_report,
            user=job.creator, guest_id="",
            fix_job_id=job.id,
            output_mode=getattr(job, 'output_mode', 'patch'),
        )
    except Exception as e:
        job.status = FixJob.Status.FAILED
        job.error_message = str(e)
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "error_message", "finished_at"])
        FixEvent.objects.create(
            job=job, seq=seq, level="error", source="system",
            message=f"Fix failed: {str(e)}",
        )
        try:
            from apps.agent_router.models import AgentRun
            from apps.agent_router.state_machine import sync_run_for_job

            sync_run_for_job(
                job_type="fix",
                job_id=job.id,
                status=AgentRun.Status.FAILED,
                message="Fix workflow failed.",
                node="fix",
                payload={
                    "error_type": e.__class__.__name__,
                    "error_message": str(e),
                },
            )
        except Exception as sync_error:
            logger.warning("Failed to sync AgentRun for fix failure: %s", sync_error)
        return

    # Check for rejection
    repairable = result.get("repairable")
    if repairable is False:
        job.repairable = False
        job.refusal_reason = result.get("refusal_reason", "")
        job.suggestions_json = result.get("suggestions_json", [])
        job.pattern_id = result.get("pattern_id", "")
        job.issue_class = result.get("issue_class", "")
        job.status = FixJob.Status.REJECTED
        job.finished_at = timezone.now()
        job.save(update_fields=[
            "repairable", "refusal_reason", "suggestions_json",
            "pattern_id", "issue_class", "status", "finished_at",
        ])
        # log event
        FixEvent.objects.create(
            job=job, seq=seq, level="warn", source="system",
            message=f"Fix rejected: {job.refusal_reason[:200]}",
        )
        return

    # Write result
    job.fix_plan = result.get("fix_plan", "")
    job.fixed_contract = result.get("fixed_contract", "")
    job.fix_patch = result.get("fix_patch", "")
    job.re_audit_result = result.get("re_audit_result")
    job.final_report = result.get("final_report")
    job.pattern_id = result.get("pattern_id", "")
    job.issue_class = result.get("issue_class", "")
    job.repairable = result.get("repairable")
    job.refusal_reason = result.get("refusal_reason", "")
    job.suggestions_json = result.get("suggestions_json")
    post_audit_id = result.get("post_audit_job_id")
    job.post_audit_job_id = post_audit_id if post_audit_id else None
    job.audit_gate_status = result.get("audit_gate_status", "")
    job.audit_gate_summary = result.get("audit_gate_summary")
    final = result.get("final_report", {}) or {}
    if getattr(job, "output_mode", "patch") == "patch" and (
        final.get("has_high_risk") is True
        or final.get("outcome_status") == "needs_review"
        or job.audit_gate_status in ("failed", "needs_review")
    ):
        job.status = FixJob.Status.NEEDS_REVIEW
    else:
        job.status = FixJob.Status.SUCCEEDED
    job.finished_at = timezone.now()
    job.save(update_fields=[
        "fix_plan", "fixed_contract", "fix_patch",
        "re_audit_result", "final_report", "post_audit_job",
        "audit_gate_status", "audit_gate_summary", "status", "finished_at",
        "pattern_id", "issue_class", "repairable", "refusal_reason",
        "suggestions_json",
    ])

    FixEvent.objects.create(
        job=job, seq=seq, level="info", source="system",
        message="Fix pipeline completed",
        payload_json={
            "verdict": final.get("verdict", "unknown"),
            "outcome_status": final.get("outcome_status"),
            "has_warnings": bool(final.get("has_warnings")),
            "has_high_risk": bool(final.get("has_high_risk")),
            "re_audit_passed": final.get("re_audit_passed", False),
            "audit_gate_status": job.audit_gate_status,
            "post_audit_job_id": job.post_audit_job_id,
        },
    )
    try:
        from apps.agent_router.models import AgentRun
        from apps.agent_router.state_machine import sync_run_for_job

        sync_run_for_job(
            job_type="fix",
            job_id=job.id,
            status=AgentRun.Status.SUCCEEDED if job.status == FixJob.Status.SUCCEEDED else AgentRun.Status.WAITING_INPUT,
            message="Fix workflow completed.",
            node="report",
            payload={
                "verdict": final.get("verdict", "unknown"),
                "re_audit_passed": final.get("re_audit_passed", False),
                "audit_gate_status": job.audit_gate_status,
            },
        )
    except Exception as sync_error:
        logger.warning("Failed to sync AgentRun for fix success: %s", sync_error)
