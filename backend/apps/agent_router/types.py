from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DispatchRequestData:
    instruction: str
    contract_source: str = ""
    requirements_text: str = ""
    vuln_report: dict[str, Any] | None = None
    audit_job_id: int | None = None
    preferred_mode: str = "deep"
    allow_auto_correction: bool = True


@dataclass(frozen=True)
class RouterResult:
    intent: str
    selected_workflow: str
    confidence: float
    reason: str
    suggested_mode: str | None = None
    missing_inputs: list[str] = field(default_factory=list)
    used_fallback: bool = False
    error_type: str = ""
    error_message: str = ""


@dataclass(frozen=True)
class ValidationResult:
    allowed: bool
    validated_workflow: str = ""
    correction_applied: bool = False
    correction_reason: str = ""
    next_action: str = "dispatch"
    message: str = ""
    suggested_workflow: str = ""
    error_type: str = ""
    execution_payload: dict[str, Any] | None = None


@dataclass(frozen=True)
class DispatchResult:
    dispatch_id: int
    run_id: int | None
    status: str
    workflow: str
    job_type: str
    job_id: int | None
    message: str = ""
    next_action: str = ""
    suggested_workflow: str = ""
