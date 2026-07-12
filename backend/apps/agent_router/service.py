from __future__ import annotations

from rest_framework import status

from .dispatcher import dispatch_validated_route
from .models import AgentDispatch, AgentRun
from .router import route_intent
from .rules import summarize_input
from .serializers import AgentRunSerializer
from .state_machine import advance_run
from .types import DispatchRequestData
from .validator import validate_route


def dispatch_agent_request(*, data: DispatchRequestData, user, guest_id: str = "") -> tuple[dict, int]:
    actor = user if getattr(user, "is_authenticated", False) else None
    dispatch = AgentDispatch.objects.create(
        creator=actor,
        instruction=data.instruction,
        input_summary=summarize_input(data.contract_source, data.requirements_text),
        status=AgentDispatch.Status.ACCEPTED,
    )
    run = AgentRun.objects.create(
        creator=actor,
        dispatch=dispatch,
        instruction=data.instruction,
        input_summary=dispatch.input_summary,
        status=AgentRun.Status.CREATED,
        current_phase=AgentRun.Phase.INTAKE,
        current_node="intake",
        progress=5,
    )
    advance_run(
        run,
        status=AgentRun.Status.ROUTING,
        phase=AgentRun.Phase.ROUTING,
        node="intent_router",
        progress=15,
        message="Agent run accepted and routing started.",
        payload={"dispatch_id": dispatch.id},
    )

    router_result = route_intent(data, user=actor, guest_id=guest_id)
    dispatch.llm_selected_workflow = router_result.selected_workflow
    dispatch.llm_intent = router_result.intent
    dispatch.llm_confidence = router_result.confidence
    dispatch.llm_reason = router_result.reason
    dispatch.llm_missing_inputs = router_result.missing_inputs
    dispatch.router_used_fallback = router_result.used_fallback
    if router_result.error_type:
        dispatch.error_type = router_result.error_type
        dispatch.error_message = router_result.error_message
    dispatch.save(
        update_fields=[
            "llm_selected_workflow",
            "llm_intent",
            "llm_confidence",
            "llm_reason",
            "llm_missing_inputs",
            "router_used_fallback",
            "error_type",
            "error_message",
            "updated_at",
        ]
    )
    advance_run(
        run,
        status=AgentRun.Status.VALIDATING,
        phase=AgentRun.Phase.VALIDATION,
        node="validator",
        progress=35,
        selected_workflow=router_result.selected_workflow,
        message="Router result recorded; validation started.",
        payload={
            "llm_selected_workflow": router_result.selected_workflow,
            "llm_intent": router_result.intent,
            "llm_confidence": router_result.confidence,
            "router_used_fallback": router_result.used_fallback,
            "missing_inputs": router_result.missing_inputs,
        },
    )

    validation = validate_route(data, router_result)
    dispatch.validated_workflow = validation.validated_workflow
    dispatch.correction_applied = validation.correction_applied
    dispatch.correction_reason = validation.correction_reason
    dispatch.save(
        update_fields=[
            "validated_workflow",
            "correction_applied",
            "correction_reason",
            "updated_at",
        ]
    )
    if validation.allowed:
        advance_run(
            run,
            status=AgentRun.Status.VALIDATING,
            phase=AgentRun.Phase.VALIDATION,
            node="validator",
            progress=45,
            validated_workflow=validation.validated_workflow,
            message="Route validation passed.",
            payload={
                "validated_workflow": validation.validated_workflow,
                "correction_applied": validation.correction_applied,
                "correction_reason": validation.correction_reason,
            },
        )

    result = dispatch_validated_route(
        dispatch=dispatch,
        run=run,
        user=actor,
        validation=validation,
    )

    http_status = status.HTTP_201_CREATED
    if result.status == AgentDispatch.Status.REJECTED:
        http_status = status.HTTP_400_BAD_REQUEST
    elif result.status == AgentDispatch.Status.FAILED:
        http_status = status.HTTP_500_INTERNAL_SERVER_ERROR

    return (
        {
            "dispatch_id": result.dispatch_id,
            "run_id": result.run_id,
            "status": result.status,
            "workflow": result.workflow,
            "job_type": result.job_type,
            "job_id": result.job_id,
            "message": result.message,
            "next_action": result.next_action,
            "suggested_workflow": result.suggested_workflow,
            "route": {
                "llm_selected_workflow": dispatch.llm_selected_workflow,
                "llm_intent": dispatch.llm_intent,
                "llm_confidence": dispatch.llm_confidence,
                "llm_reason": dispatch.llm_reason,
                "router_used_fallback": dispatch.router_used_fallback,
                "validated_workflow": dispatch.validated_workflow,
                "correction_applied": dispatch.correction_applied,
                "correction_reason": dispatch.correction_reason,
                "error_type": dispatch.error_type,
            },
            "run": AgentRunSerializer(run).data,
        },
        http_status,
    )
