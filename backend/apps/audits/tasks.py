from __future__ import annotations

import os
import logging

from celery import shared_task
from django.conf import settings
from django.utils import timezone

from .models import AuditEvent, AuditJob

_MAX_STATUS_LOG_ITEMS = 120
logger = logging.getLogger(__name__)


def _truncate_status_log(log: list | None) -> list:
    if not log:
        return []
    if len(log) <= _MAX_STATUS_LOG_ITEMS:
        return list(log)
    head = list(log[:_MAX_STATUS_LOG_ITEMS])
    head.append(
        {
            "node": "system",
            "message": f"... truncated, total {len(log)} status_log entries, kept first {_MAX_STATUS_LOG_ITEMS} entries",
        }
    )
    return head


@shared_task(bind=True)
def run_audit_job(self, job_id: int) -> None:
    job = AuditJob.objects.get(id=job_id)
    job.status = AuditJob.Status.RUNNING
    job.started_at = timezone.now()
    job.save(update_fields=["status", "started_at"])
    try:
        from apps.agent_router.models import AgentRun
        from apps.agent_router.state_machine import sync_run_for_job

        sync_run_for_job(
            job_type="audit",
            job_id=job.id,
            status=AgentRun.Status.RUNNING,
            message="Audit workflow started.",
            node="auditor",
            payload={"audit_mode": job.mode},
        )
    except Exception as sync_error:
        logger.warning("Failed to sync AgentRun for audit start: %s", sync_error)

    def emit(seq: int, message: str, payload: dict | None = None, source: str = "agent") -> None:
        AuditEvent.objects.create(
            job=job,
            seq=seq,
            level="info",
            source=source,
            message=message,
            payload_json=payload or {},
        )

    try:
        mode = (job.mode or "deep").strip().lower()
        if mode not in ("quick", "deep"):
            mode = "deep"
        emit(2, "Audit started", {"audit_mode": mode})
        from apps.agents import run_audit

        if mode == "deep" and (
            getattr(settings, "DEBUG", False)
            or os.environ.get("AUTOAUDIT_SANDBOX_CONSOLE_PRINT", "").strip().lower()
            in ("1", "true", "yes", "on")
        ):
            print(
                f"[AutoAudit] job_id={job_id} started run_audit(deep) in worker, about to call Docker Foundry",
                flush=True,
            )
        state = run_audit(
            job.input_contract,
            audit_mode=mode,
            model_id=job.model_id or "",
            audit_job=job,
            user=job.creator,
            guest_id="",
        )
        final_report = (state or {}).get("final_report") or {}
        status_log = _truncate_status_log((state or {}).get("status_log"))

        emit(
            3,
            "Audit completed",
            {
                "rag_context_count": final_report.get("rag_context_count"),
                "sandbox_success": final_report.get("sandbox_success"),
                "sandbox_error_type": final_report.get("sandbox_error_type"),
            },
        )

        vuln_hypothesis = final_report.get("vuln_hypothesis") or "Unclassified"
        poc = final_report.get("generated_poc") or ""
        unified_result = {
            "vuln_type": vuln_hypothesis,
            "attack_mechanism": vuln_hypothesis,
            "poc_code": poc,
            "raw": final_report,
        }
        emit(
            4,
            "Audit result",
            {
                "result": unified_result,
                "final_report": final_report,
                "status_log": status_log,
            },
        )

        from .services import evaluate_audit_gate

        gate = evaluate_audit_gate(job=job, final_report=final_report)
        emit(5, "Audit gate evaluated", gate.to_dict())

        job.status = AuditJob.Status.SUCCEEDED
        job.finished_at = timezone.now()
        job.gate_status = gate.status
        job.gate_summary = gate.to_dict()
        job.save(update_fields=["status", "finished_at", "gate_status", "gate_summary"])
        try:
            from apps.agent_router.models import AgentRun
            from apps.agent_router.state_machine import sync_run_for_job

            sync_run_for_job(
                job_type="audit",
                job_id=job.id,
                status=AgentRun.Status.SUCCEEDED,
                message="Audit workflow completed.",
                node="generate_report",
                payload={
                    "rag_context_count": final_report.get("rag_context_count"),
                    "sandbox_success": final_report.get("sandbox_success"),
                },
            )
        except Exception as sync_error:
            logger.warning("Failed to sync AgentRun for audit success: %s", sync_error)
    except Exception as e:
        AuditEvent.objects.create(
            job=job,
            seq=999,
            level="error",
            source="agent",
            message="Audit failed",
            payload_json={"error": str(e)},
        )
        job.status = AuditJob.Status.FAILED
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "finished_at"])
        try:
            from apps.agent_router.models import AgentRun
            from apps.agent_router.state_machine import sync_run_for_job

            sync_run_for_job(
                job_type="audit",
                job_id=job.id,
                status=AgentRun.Status.FAILED,
                message="Audit workflow failed.",
                node="audit",
                payload={
                    "error_type": e.__class__.__name__,
                    "error_message": str(e),
                },
            )
        except Exception as sync_error:
            logger.warning("Failed to sync AgentRun for audit failure: %s", sync_error)
        raise
