from __future__ import annotations

from .models import AgentDispatch
from .rules import (
    detect_rule_intent,
    explicit_vuln_in_instruction,
    infer_audit_mode,
    inferred_vuln_report,
    looks_like_solidity,
    normalize_text,
)
from .types import DispatchRequestData, RouterResult, ValidationResult


def _reject(
    error_type: str,
    message: str,
    *,
    suggested_workflow: str = "",
    next_action: str = "ask_missing_input",
) -> ValidationResult:
    return ValidationResult(
        allowed=False,
        next_action=next_action,
        message=message,
        suggested_workflow=suggested_workflow,
        error_type=error_type,
    )


def _allow(
    workflow: str,
    payload: dict,
    router_output: RouterResult,
    *,
    correction_reason: str = "",
    allow_auto_correction: bool = True,
) -> ValidationResult:
    correction = router_output.selected_workflow != workflow
    if correction and not allow_auto_correction:
        return _reject(
            "route_correction_required",
            "LLM routing result conflicts with backend validation rules, and this request does not allow auto-correction.",
            next_action="route_rejected",
        )
    return ValidationResult(
        allowed=True,
        validated_workflow=workflow,
        correction_applied=correction,
        correction_reason=correction_reason if correction else "",
        execution_payload=payload,
    )


def validate_route(data: DispatchRequestData, router_output: RouterResult) -> ValidationResult:
    instruction = normalize_text(data.instruction)
    if not instruction:
        return _reject("missing_instruction", "instruction cannot be empty.")

    has_contract = looks_like_solidity(data.contract_source)
    rule_intent = detect_rule_intent(instruction, has_contract=has_contract)
    selected = router_output.selected_workflow

    if has_contract and rule_intent == "audit":
        return _allow(
            AgentDispatch.Workflow.AUDIT,
            {
                "input_contract": data.contract_source,
                "mode": infer_audit_mode(instruction, data.preferred_mode),
            },
            router_output,
            correction_reason="Input contains Solidity source and user intent is vulnerability inspection.",
            allow_auto_correction=data.allow_auto_correction,
        )

    if rule_intent == "generation" and not has_contract:
        text = normalize_text(data.requirements_text) or instruction
        if len(text) < 10:
            return _reject(
                "missing_requirements_text",
                "Generation task needs a clearer requirement description.",
            )
        return _allow(
            AgentDispatch.Workflow.GENERATION,
            {"input_description": text},
            router_output,
            correction_reason="Generation intent without existing Solidity source.",
            allow_auto_correction=data.allow_auto_correction,
        )

    if rule_intent == "fix":
        if not has_contract and not data.audit_job_id:
            return _reject(
                "missing_contract_for_fix",
                "Fix tasks require original contract source code or a linkable audit_job_id.",
            )

        vuln_report = data.vuln_report or {}
        if not vuln_report and not data.audit_job_id:
            if explicit_vuln_in_instruction(instruction):
                vuln_report = inferred_vuln_report(instruction)
            else:
                return _reject(
                    "missing_vuln_context",
                    "Vulnerability report is missing, so fix cannot run directly. Run an audit first or provide a specific vulnerability description.",
                    suggested_workflow=AgentDispatch.Workflow.AUDIT,
                )

        return _allow(
            AgentDispatch.Workflow.FIX,
            {
                "original_contract": data.contract_source,
                "vuln_report": vuln_report,
                "audit_job_id": data.audit_job_id,
            },
            router_output,
            correction_reason="Fix intent with contract and vulnerability context.",
            allow_auto_correction=data.allow_auto_correction,
        )

    if selected == AgentDispatch.Workflow.AUDIT:
        if router_output.confidence < 0.45:
            return _reject(
                "low_route_confidence",
                "Routing confidence is low. Clearly state whether you need audit, generation, or fix.",
                next_action="ask_clarification",
            )
        if not has_contract:
            return _reject(
                "missing_contract_for_audit",
                "Audit task requires Solidity contract source.",
            )
        return _allow(
            AgentDispatch.Workflow.AUDIT,
            {
                "input_contract": data.contract_source,
                "mode": infer_audit_mode(instruction, data.preferred_mode),
            },
            router_output,
            allow_auto_correction=data.allow_auto_correction,
        )

    if selected == AgentDispatch.Workflow.GENERATION:
        if router_output.confidence < 0.45:
            return _reject(
                "low_route_confidence",
                "Routing confidence is low. Clearly state whether you need audit, generation, or fix.",
                next_action="ask_clarification",
            )
        text = normalize_text(data.requirements_text) or instruction
        if len(text) < 10:
            return _reject("missing_requirements_text", "Generation task needs a clearer requirement description.")
        return _allow(
            AgentDispatch.Workflow.GENERATION,
            {"input_description": text},
            router_output,
            allow_auto_correction=data.allow_auto_correction,
        )

    if selected == AgentDispatch.Workflow.FIX:
        if router_output.confidence < 0.45:
            return _reject(
                "low_route_confidence",
                "Routing confidence is low. Clearly state whether you need audit, generation, or fix.",
                next_action="ask_clarification",
            )
        return _reject(
            "missing_vuln_context",
            "Fix task requires a vulnerability report, audit_job_id, or clear vulnerability description.",
            suggested_workflow=AgentDispatch.Workflow.AUDIT,
        )

    return _reject(
        "unsupported_or_ambiguous_intent",
        "Current instruction cannot be routed reliably to audit, generation, or fix. Provide the task type or input content.",
        next_action="ask_clarification",
    )
