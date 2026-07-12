"""
LangGraph contract generation workflow state.
"""

from __future__ import annotations

from typing import TypedDict


class GenerationState(TypedDict, total=False):
    """Generation pipeline state"""

    requirements_text: str
    user: object
    guest_id: str
    generation_job_id: int
    analysis_result: str
    contract_code: str
    test_code: str
    deploy_script: str
    package_validation_status: str
    package_validation_issues: list
    package_validation_round: int
    sandbox_result: dict
    post_audit_job_id: int
    audit_gate_status: str
    audit_gate_summary: dict
    audit_repair_round: int
    audit_repair_history: list
    repair_notes: str
    delivery_ready: bool
    retry_count: int
    status_log: list
    final_package: dict

    # Pattern recognition fields
    pattern_id: str
    pattern_confidence: float
    support_status: str
    refusal_reason: str
    output_mode: str
