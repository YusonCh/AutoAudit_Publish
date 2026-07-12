from __future__ import annotations

import json

from langchain_core.messages import HumanMessage, SystemMessage

from apps.iam.llm_service import invoke_llm

from .models import AgentDispatch
from .rules import detect_rule_intent, looks_like_solidity, workflow_for_intent
from .types import DispatchRequestData, RouterResult


ROUTER_SYSTEM = """
You are AutoAudit's workflow router. Select exactly one backend workflow for the
user request. Return only JSON, no markdown.

Allowed workflows:
- audit_workflow: inspect existing Solidity source for vulnerabilities, PoC, audit, security analysis.
- generation_workflow: generate Solidity code/tests/deploy scripts from requirements.
- fix_workflow: fix an existing contract using a vulnerability report or explicit vulnerability context.
- chat_workflow: explain existing reports/logs/results without creating a new job.
- sandbox_workflow: run an existing contract and test/PoC. Use only when both contract and test/PoC are provided.

JSON schema:
{
  "intent": "audit|generation|fix|chat|sandbox|unknown",
  "selected_workflow": "audit_workflow|generation_workflow|fix_workflow|chat_workflow|sandbox_workflow|",
  "confidence": 0.0,
  "reason": "short reason",
  "suggested_mode": "quick|deep|null",
  "missing_inputs": []
}
""".strip()


def fallback_route(data: DispatchRequestData, *, error_type: str = "", error_message: str = "") -> RouterResult:
    has_contract = looks_like_solidity(data.contract_source)
    intent = detect_rule_intent(data.instruction, has_contract=has_contract)
    workflow = workflow_for_intent(intent)
    missing_inputs: list[str] = []
    confidence = 0.0

    if intent == "audit" and not has_contract:
        missing_inputs.append("contract_source")
    elif intent == "generation" and not (data.requirements_text or data.instruction):
        missing_inputs.append("requirements_text")
    elif intent == "fix":
        if not has_contract and not data.audit_job_id:
            missing_inputs.append("contract_source")
        if not data.vuln_report and not data.audit_job_id:
            missing_inputs.append("vuln_report")

    if workflow and not missing_inputs:
        confidence = 0.75
    elif workflow:
        confidence = 0.55

    return RouterResult(
        intent=intent,
        selected_workflow=workflow,
        confidence=confidence,
        reason="Rule fallback route based on instruction keywords and input fields.",
        suggested_mode=data.preferred_mode if data.preferred_mode in ("quick", "deep") else None,
        missing_inputs=missing_inputs,
        used_fallback=True,
        error_type=error_type,
        error_message=error_message,
    )


def route_intent(data: DispatchRequestData, *, user=None, guest_id: str = "") -> RouterResult:
    try:
        prompt = {
            "instruction": data.instruction,
            "has_contract_source": bool(data.contract_source.strip()),
            "contract_source_preview": data.contract_source[:1200],
            "requirements_text": data.requirements_text[:1200],
            "has_vuln_report": bool(data.vuln_report),
            "audit_job_id": data.audit_job_id,
            "preferred_mode": data.preferred_mode,
        }
        result = invoke_llm(
            app="router",
            workflow="agent_router",
            node="intent_router",
            user=user,
            guest_id=guest_id,
            temperature=0,
            max_tokens=400,
            expect_json=True,
            messages=[
                SystemMessage(content=ROUTER_SYSTEM),
                HumanMessage(content=json.dumps(prompt, ensure_ascii=False)),
            ],
        )
        parsed = result.parsed_json or {}
        workflow = str(parsed.get("selected_workflow") or "")
        allowed = {choice.value for choice in AgentDispatch.Workflow}
        if workflow and workflow not in allowed:
            workflow = ""
        confidence = float(parsed.get("confidence") or 0.0)
        confidence = max(0.0, min(confidence, 1.0))
        missing = parsed.get("missing_inputs") or []
        if not isinstance(missing, list):
            missing = []
        return RouterResult(
            intent=str(parsed.get("intent") or "unknown"),
            selected_workflow=workflow,
            confidence=confidence,
            reason=str(parsed.get("reason") or ""),
            suggested_mode=parsed.get("suggested_mode"),
            missing_inputs=[str(item) for item in missing],
        )
    except Exception as exc:
        return fallback_route(
            data,
            error_type="router_llm_error",
            error_message=str(exc),
        )
