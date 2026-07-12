"""
LangGraph audit workflow state (RAG + PoC + sandbox / repair).
"""

from __future__ import annotations

from typing import Optional, TypedDict


class AuditState(TypedDict, total=False):
    """LangGraph state schema."""

    contract_source: str
    # quick=RAG+LLM PoC only, no Docker forge; deep=execute PoC through MCP Foundry sandbox
    audit_mode: str
    model_id: str  # 可选：指定 LLM 模型 ID，空=后端default
    audit_job: object
    user: object
    guest_id: str
    candidate_findings: list
    active_finding: dict
    finding_results: list
    kg_evidence: dict
    vuln_hypothesis: str
    focused_context: dict
    verification_plan: dict
    rag_context: list
    generated_poc: str
    poc_status: str
    poc_error: str
    poc_required: bool
    verification_status: str
    sanitizer_result: dict
    differential_evidence: dict
    sandbox_result: dict
    import_gate_result: dict  # {passed: bool, unsupported_imports: list[str], message: str}
    sandbox_history: list
    sandbox_repair_summary: dict
    poc_repair_fallback: dict
    sandbox_reflection: dict  # LLM re-evaluation after sandbox failure
    rag_audit_result: dict  # independent RAG auditor (rag.auditor.audit) result
    retry_count: int
    reentrancy_suspected: bool | None
    status_log: list
    final_report: Optional[dict]
    debate_room_id: int
    debate_status: str
    debate_summary: dict
