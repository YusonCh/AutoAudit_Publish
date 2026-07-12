"""
Contract generation Celery async task.
"""

from __future__ import annotations

import logging

from celery import shared_task
from django.utils import timezone

from .flow.nodes import summarize_generation_outcome
from .models import GenerationEvent, GenerationJob

logger = logging.getLogger(__name__)


@shared_task(bind=True, max_retries=0)
def run_generation_job(self, job_id: int):
    """Run contract generation pipeline asynchronously"""
    try:
        job = GenerationJob.objects.get(id=job_id)
    except GenerationJob.DoesNotExist:
        return

    job.status = GenerationJob.Status.RUNNING
    job.started_at = timezone.now()
    job.save(update_fields=["status", "started_at"])
    try:
        from apps.agent_router.models import AgentRun
        from apps.agent_router.state_machine import sync_run_for_job

        sync_run_for_job(
            job_type="generation",
            job_id=job.id,
            status=AgentRun.Status.RUNNING,
            message="Generation workflow started.",
            node="analyze",
            payload={},
        )
    except Exception as sync_error:
        logger.warning("Failed to sync AgentRun for generation start: %s", sync_error)

    seq = 2
    GenerationEvent.objects.create(
        job=job, seq=seq, level="info", source="system",
        message="Generation pipeline started",
    )
    seq += 1

    try:
        from .flow import run_generation
        result = run_generation(
            job.input_description,
            user=job.creator,
            guest_id="",
            generation_job_id=job.id,
            pattern_id=getattr(job, 'pattern_id', ''),
            output_mode=getattr(job, 'output_mode', 'draft'),
        )
    except Exception as e:
        job.status = GenerationJob.Status.FAILED
        job.error_message = str(e)
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "error_message", "finished_at"])
        GenerationEvent.objects.create(
            job=job, seq=seq, level="error", source="system",
            message=f"Generation failed: {str(e)}",
        )
        try:
            from apps.agent_router.models import AgentRun
            from apps.agent_router.state_machine import sync_run_for_job

            sync_run_for_job(
                job_type="generation",
                job_id=job.id,
                status=AgentRun.Status.FAILED,
                message="Generation workflow failed.",
                node="generation",
                payload={
                    "error_type": e.__class__.__name__,
                    "error_message": str(e),
                },
            )
        except Exception as sync_error:
            logger.warning("Failed to sync AgentRun for generation failure: %s", sync_error)
        return

    # Write result
    final_package = result.get("final_package", {})
    job.generated_contract = final_package.get("contract_code", "")
    job.generated_test = final_package.get("test_code", "")
    job.generated_deploy = final_package.get("deploy_script", "")
    job.sandbox_result = result.get("sandbox_result")
    job.final_package = final_package
    post_audit_id = result.get("post_audit_job_id")
    job.post_audit_job_id = post_audit_id if post_audit_id else None
    job.audit_gate_status = result.get("audit_gate_status", "")
    job.audit_gate_summary = result.get("audit_gate_summary")
    job.pattern_id = result.get("pattern_id", "")
    job.pattern_confidence = result.get("pattern_confidence")
    job.support_status = result.get("support_status", "unknown")
    outcome = summarize_generation_outcome(result)
    job.refusal_reason = outcome.get("refusal_reason", "")
    job.draft_status = outcome.get("draft_status", final_package.get("draft_status", ""))
    delivery_ready = bool(outcome.get("delivery_ready"))
    outcome_status = outcome.get("status")
    if outcome_status == "succeeded":
        job.status = GenerationJob.Status.SUCCEEDED
    elif outcome_status == "needs_review":
        job.status = GenerationJob.Status.NEEDS_REVIEW
    else:
        job.status = GenerationJob.Status.REJECTED
    job.finished_at = timezone.now()
    job.save(update_fields=[
        "generated_contract", "generated_test", "generated_deploy",
        "sandbox_result", "final_package", "post_audit_job",
        "audit_gate_status", "audit_gate_summary", "status", "finished_at",
        "pattern_id", "pattern_confidence", "support_status", "refusal_reason", "draft_status",
    ])

    GenerationEvent.objects.create(
        job=job, seq=seq, level="info", source="system",
        message="Generation pipeline completed",
        payload_json={
            "contract_len": len(job.generated_contract),
            "test_len": len(job.generated_test),
            "deploy_len": len(job.generated_deploy),
            "audit_gate_status": job.audit_gate_status,
            "post_audit_job_id": job.post_audit_job_id,
            "delivery_ready": delivery_ready,
            "has_warnings": bool(outcome.get("has_warnings")),
            "audit_repair_round": final_package.get("audit_repair_round", 0),
            "pattern_id": job.pattern_id,
            "pattern_confidence": job.pattern_confidence,
            "support_status": job.support_status,
        },
    )
    try:
        from apps.agent_router.models import AgentRun
        from apps.agent_router.state_machine import sync_run_for_job

        sync_run_for_job(
            job_type="generation",
            job_id=job.id,
            status=AgentRun.Status.SUCCEEDED if job.status == GenerationJob.Status.SUCCEEDED else (
                AgentRun.Status.WAITING_INPUT if job.status == GenerationJob.Status.NEEDS_REVIEW else AgentRun.Status.REJECTED
            ),
            message="Generation workflow completed.",
            node="package",
            payload={
                "contract_len": len(job.generated_contract),
                "test_len": len(job.generated_test),
                "deploy_len": len(job.generated_deploy),
                "audit_gate_status": job.audit_gate_status,
                "delivery_ready": delivery_ready,
                "has_warnings": bool(outcome.get("has_warnings")),
                "pattern_id": job.pattern_id,
                "support_status": job.support_status,
            },
        )
    except Exception as sync_error:
        logger.warning("Failed to sync AgentRun for generation success: %s", sync_error)
