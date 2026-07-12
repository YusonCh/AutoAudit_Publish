"""
LangGraph vulnerability fix workflow state.
"""

from __future__ import annotations

from typing import TypedDict


class FixState(TypedDict, total=False):
    """Fix pipeline state"""

    original_contract: str
    user: object
    guest_id: str
    fix_job_id: int
    vuln_report: dict
    fix_plan: str
    fixed_contract: str
    fix_patch: str
    re_audit_result: dict
    post_audit_job_id: int
    audit_gate_status: str
    audit_gate_summary: dict
    audit_repair_round: int
    audit_repair_history: list
    repair_notes: str
    status_log: list
    final_report: dict
    pattern_id: str
    issue_class: str
    repairable: bool
    refusal_reason: str
    suggestions_json: list
    output_mode: str
