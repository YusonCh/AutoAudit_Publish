from __future__ import annotations

from dataclasses import dataclass

from django.db import transaction

from apps.audits.models import AuditEvent, AuditJob
from apps.audits.tasks import run_audit_job
from apps.audits.views import _gen_contract_id, _make_summary
from apps.fix.models import FixEvent, FixJob
from apps.fix.targeting import is_fixable_audit_job
from apps.fix.tasks import run_fix_job
from apps.generation.models import GenerationEvent, GenerationJob
from apps.generation.tasks import run_generation_job

from .models import AgentDispatch
from .models import AgentRun
from .state_machine import advance_run, workflow_phase
from .types import DispatchResult, ValidationResult


@dataclass(frozen=True)
class _CreatedJob:
    job_type: str
    job_id: int


def _extract_vuln_report(audit_job: AuditJob) -> dict:
    events = audit_job.events.filter(source="agent").order_by("seq")
    for ev in events:
        payload = ev.payload_json or {}
        if "final_report" in payload:
            return payload.get("final_report") or {}
        if "result" in payload:
            return payload.get("result") or {}
        if "vuln_hypothesis" in payload:
            return payload
    return {}


def _create_audit_job(*, dispatch: AgentDispatch, user, payload: dict) -> _CreatedJob:
    contract = payload["input_contract"]
    mode = payload.get("mode") or "deep"
    job = AuditJob.objects.create(
        creator=user,
        mode=mode,
        input_contract=contract,
        status=AuditJob.Status.QUEUED,
        contract_id=_gen_contract_id(user),
        contract_summary=_make_summary(contract),
    )
    AuditEvent.objects.create(
        job=job,
        seq=1,
        level="info",
        source="system",
        message="Audit job created by agent router",
        payload_json={
            "dispatch_id": dispatch.id,
            "mode": job.mode,
            "validated_workflow": AgentDispatch.Workflow.AUDIT,
        },
    )
    transaction.on_commit(lambda: run_audit_job.delay(job.id))
    return _CreatedJob(job_type="audit", job_id=job.id)


def _create_generation_job(*, dispatch: AgentDispatch, user, payload: dict) -> _CreatedJob:
    description = payload["input_description"]
    job = GenerationJob.objects.create(
        creator=user,
        input_description=description,
        status=GenerationJob.Status.QUEUED,
        contract_id=_gen_contract_id(user),
        contract_summary=description[:30].strip(),
    )
    GenerationEvent.objects.create(
        job=job,
        seq=1,
        level="info",
        source="system",
        message="Generation job created by agent router",
        payload_json={
            "dispatch_id": dispatch.id,
            "input_length": len(job.input_description),
            "validated_workflow": AgentDispatch.Workflow.GENERATION,
        },
    )
    transaction.on_commit(lambda: run_generation_job.delay(job.id))
    return _CreatedJob(job_type="generation", job_id=job.id)


def _create_fix_job(*, dispatch: AgentDispatch, user, payload: dict) -> _CreatedJob:
    audit_job_id = payload.get("audit_job_id")
    original_contract = payload.get("original_contract") or ""
    vuln_report = payload.get("vuln_report") or {}
    audit_job = None

    if audit_job_id:
        audit_job = AuditJob.objects.get(id=audit_job_id, creator=user)
        if not is_fixable_audit_job(audit_job):
            raise ValueError(
                "Fix targets must be top-level audit jobs, not embedded generation/fix gate checks."
            )
        if not original_contract:
            original_contract = audit_job.input_contract
        if not vuln_report:
            vuln_report = _extract_vuln_report(audit_job)
    else:
        raise ValueError("Fix requires a top-level audit_job_id.")

    cid = (
        audit_job.contract_id
        if audit_job and audit_job.contract_id
        else _gen_contract_id(user)
    )
    summary = (
        audit_job.contract_summary
        if audit_job and audit_job.contract_summary
        else _make_summary(original_contract)
    )
    job = FixJob.objects.create(
        creator=user,
        audit_job=audit_job,
        original_contract=original_contract,
        vuln_report=vuln_report or {},
        status=FixJob.Status.QUEUED,
        contract_id=cid,
        contract_summary=summary,
    )
    FixEvent.objects.create(
        job=job,
        seq=1,
        level="info",
        source="system",
        message="Fix job created by agent router",
        payload_json={
            "dispatch_id": dispatch.id,
            "audit_job_id": audit_job_id,
            "validated_workflow": AgentDispatch.Workflow.FIX,
        },
    )
    transaction.on_commit(lambda: run_fix_job.delay(job.id))
    return _CreatedJob(job_type="fix", job_id=job.id)


def dispatch_validated_route(
    *,
    dispatch: AgentDispatch,
    run: AgentRun | None = None,
    user,
    validation: ValidationResult,
) -> DispatchResult:
    if not validation.allowed:
        dispatch.status = AgentDispatch.Status.REJECTED
        dispatch.next_action = validation.next_action
        dispatch.suggested_workflow = validation.suggested_workflow
        dispatch.error_type = validation.error_type
        dispatch.error_message = validation.message
        dispatch.save(
            update_fields=[
                "status",
                "next_action",
                "suggested_workflow",
                "error_type",
                "error_message",
                "updated_at",
            ]
        )
        if run is not None:
            advance_run(
                run,
                status=AgentRun.Status.REJECTED,
                phase=AgentRun.Phase.VALIDATION,
                node="validator",
                progress=100,
                error_type=validation.error_type,
                error_message=validation.message,
                message=validation.message,
                payload={
                    "suggested_workflow": validation.suggested_workflow,
                    "next_action": validation.next_action,
                },
            )
        return DispatchResult(
            dispatch_id=dispatch.id,
            run_id=run.id if run is not None else None,
            status=dispatch.status,
            workflow="",
            job_type="",
            job_id=None,
            message=validation.message,
            next_action=validation.next_action,
            suggested_workflow=validation.suggested_workflow,
        )

    payload = validation.execution_payload or {}
    try:
        if run is not None:
            advance_run(
                run,
                status=AgentRun.Status.DISPATCHING,
                phase=AgentRun.Phase.DISPATCH,
                node="dispatcher",
                progress=55,
                validated_workflow=validation.validated_workflow,
                message="Validated route is being dispatched.",
                payload={"validated_workflow": validation.validated_workflow},
            )
        with transaction.atomic():
            if validation.validated_workflow == AgentDispatch.Workflow.AUDIT:
                created = _create_audit_job(dispatch=dispatch, user=user, payload=payload)
            elif validation.validated_workflow == AgentDispatch.Workflow.GENERATION:
                created = _create_generation_job(dispatch=dispatch, user=user, payload=payload)
            elif validation.validated_workflow == AgentDispatch.Workflow.FIX:
                created = _create_fix_job(dispatch=dispatch, user=user, payload=payload)
            else:
                raise RuntimeError(f"Unsupported workflow: {validation.validated_workflow}")

            dispatch.status = AgentDispatch.Status.DISPATCHED
            dispatch.target_job_type = created.job_type
            dispatch.target_job_id = created.job_id
            dispatch.save(
                update_fields=[
                    "status",
                    "target_job_type",
                    "target_job_id",
                    "updated_at",
                ]
            )
            if run is not None:
                if created.job_type == "audit":
                    run.audit_job_id = created.job_id
                    job_update_fields = ["audit_job", "updated_at"]
                elif created.job_type == "generation":
                    run.generation_job_id = created.job_id
                    job_update_fields = ["generation_job", "updated_at"]
                elif created.job_type == "fix":
                    run.fix_job_id = created.job_id
                    job_update_fields = ["fix_job", "updated_at"]
                else:
                    job_update_fields = ["updated_at"]
                run.save(update_fields=job_update_fields)
                advance_run(
                    run,
                    status=AgentRun.Status.DISPATCHED,
                    phase=workflow_phase(validation.validated_workflow),
                    node="job_created",
                    progress=65,
                    message="Workflow job created and queued.",
                    payload={
                        "job_type": created.job_type,
                        "job_id": created.job_id,
                        "validated_workflow": validation.validated_workflow,
                    },
                )
        return DispatchResult(
            dispatch_id=dispatch.id,
            run_id=run.id if run is not None else None,
            status=dispatch.status,
            workflow=validation.validated_workflow,
            job_type=created.job_type,
            job_id=created.job_id,
        )
    except Exception as exc:
        dispatch.status = AgentDispatch.Status.FAILED
        dispatch.error_type = "dispatcher_failed"
        dispatch.error_message = str(exc)
        dispatch.save(update_fields=["status", "error_type", "error_message", "updated_at"])
        if run is not None:
            advance_run(
                run,
                status=AgentRun.Status.FAILED,
                phase=AgentRun.Phase.DISPATCH,
                node="dispatcher",
                progress=100,
                error_type="dispatcher_failed",
                error_message=str(exc),
                message="Dispatcher failed.",
                payload={"error_message": str(exc)},
            )
        return DispatchResult(
            dispatch_id=dispatch.id,
            run_id=run.id if run is not None else None,
            status=dispatch.status,
            workflow=validation.validated_workflow,
            job_type="",
            job_id=None,
            message=str(exc),
        )
