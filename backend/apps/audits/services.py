from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from django.utils import timezone

from .models import AuditEvent, AuditJob
from .views import _gen_contract_id, _make_summary


@dataclass(frozen=True)
class AuditGateResult:
    status: str
    risk_level: str
    summary: str
    blocking_findings: list[dict[str, Any]]
    audit_job_id: int
    final_report: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "risk_level": self.risk_level,
            "summary": self.summary,
            "blocking_findings": self.blocking_findings,
            "audit_job_id": self.audit_job_id,
            "final_report": self.final_report,
        }


def run_embedded_audit(
    *,
    contract: str,
    mode: str,
    user=None,
    source_type: str,
    source_id: int,
    gate_context: str,
    title: str = "",
    guest_id: str = "",
) -> AuditGateResult:
    """Run an audit synchronously inside another workflow and evaluate its gate."""

    audit_mode = (mode or "quick").strip().lower()
    if audit_mode not in ("quick", "deep"):
        audit_mode = "quick"

    job = AuditJob.objects.create(
        creator=user if getattr(user, "is_authenticated", False) else None,
        title=title or f"{gate_context} audit",
        trigger_type=AuditJob.TriggerType.API,
        mode=audit_mode,
        input_contract=contract,
        status=AuditJob.Status.RUNNING,
        started_at=timezone.now(),
        contract_id=_gen_contract_id(user),
        contract_summary=_make_summary(contract),
        source_type=source_type,
        source_id=source_id,
        gate_context=gate_context,
    )
    _emit(job, 1, "Embedded audit job created", {"source_type": source_type, "source_id": source_id}, source="system")
    _emit(job, 2, "Embedded audit started", {"audit_mode": audit_mode})

    try:
        from apps.agents import run_audit

        state = run_audit(
            contract,
            audit_mode=audit_mode,
            audit_job=job,
            user=user,
            guest_id=guest_id,
        )
        final_report = (state or {}).get("final_report") or {}
        status_log = (state or {}).get("status_log") or []
        _emit(
            job,
            3,
            "Embedded audit completed",
            {
                "rag_context_count": final_report.get("rag_context_count"),
                "sandbox_success": final_report.get("sandbox_success"),
                "sandbox_error_type": final_report.get("sandbox_error_type"),
            },
        )
        _emit(
            job,
            4,
            "Embedded audit result",
            {
                "final_report": final_report,
                "status_log": status_log[:120],
            },
        )
        gate = evaluate_audit_gate(job=job, final_report=final_report)
        job.status = AuditJob.Status.SUCCEEDED
        job.finished_at = timezone.now()
        job.gate_status = gate.status
        job.gate_summary = gate.to_dict()
        job.save(update_fields=["status", "finished_at", "gate_status", "gate_summary"])
        _emit(job, 5, "Audit gate evaluated", gate.to_dict())
        return gate
    except Exception as exc:
        final_report = {
            "error_type": exc.__class__.__name__,
            "error_message": str(exc),
        }
        gate = AuditGateResult(
            status="needs_review",
            risk_level="unknown",
            summary=f"Embedded audit failed: {exc}",
            blocking_findings=[],
            audit_job_id=job.id,
            final_report=final_report,
        )
        job.status = AuditJob.Status.FAILED
        job.finished_at = timezone.now()
        job.gate_status = gate.status
        job.gate_summary = gate.to_dict()
        job.save(update_fields=["status", "finished_at", "gate_status", "gate_summary"])
        _emit(
            job,
            999,
            "Embedded audit failed",
            {
                "error_type": exc.__class__.__name__,
                "error_message": str(exc),
                "gate": gate.to_dict(),
            },
            level="error",
        )
        return gate


def evaluate_audit_gate(*, job: AuditJob, final_report: dict[str, Any]) -> AuditGateResult:
    """Convert an audit final_report into a gate decision."""

    report = final_report or {}
    sandbox_success = report.get("sandbox_success")
    sandbox_error_type = str(report.get("sandbox_error_type") or "")
    differential_evidence = report.get("differential_evidence") or {}
    differential_confirmed = (
        isinstance(differential_evidence, dict)
        and differential_evidence.get("confirmed") is True
    )
    hypothesis = str(report.get("vuln_hypothesis") or "")
    sandbox_output = "\n".join(
        str(report.get(key) or "")
        for key in ("sandbox_stdout", "sandbox_stderr", "sandbox_test_summary")
    )
    stderr = str(report.get("sandbox_stderr") or "")
    risk_level = _infer_risk_level(report)
    blocking_findings = _blocking_findings(report, risk_level)
    review_findings = _review_findings(report)

    if differential_confirmed:
        status = "failed"
        risk_level = "high" if risk_level in ("low", "medium") else risk_level
        blocking_findings = blocking_findings or [
            {
                "title": "Differential exploit evidence",
                "severity": risk_level,
                "rationale": str(differential_evidence.get("reason") or "Sandbox produced pre/post exploit evidence.")[:500],
            }
        ]
        summary = "Audit gate failed because sandbox execution produced differential exploit evidence."
    elif sandbox_error_type == "test_fail" and risk_level in ("critical", "high") and _blocked_exploit_signal(
        sandbox_output + "\n" + hypothesis
    ):
        status = "failed"
        risk_level = "high" if risk_level == "low" else risk_level
        blocking_findings = blocking_findings or [
            {
                "title": "High-risk exploit path failed in sandbox",
                "severity": risk_level,
                "rationale": "Sandbox output shows a blocked exploit signal for a high-risk hypothesis.",
            }
        ]
        summary = "Audit gate failed because a high-risk exploit path was exercised and failed in sandbox."
    elif blocking_findings:
        status = "failed"
        risk_level = _max_risk_level(
            risk_level,
            [str(item.get("severity") or item.get("risk") or "") for item in blocking_findings],
        )
        summary = "Audit gate failed because verified or statically supported high-risk findings were present."
    elif review_findings:
        status = "needs_review"
        risk_level = _max_risk_level(
            risk_level,
            [str(item.get("severity") or item.get("risk") or "") for item in review_findings],
        )
        blocking_findings = review_findings
        summary = "Audit needs review because findings were detected but not dynamically verified."
    elif risk_level in ("critical", "high"):
        status = "needs_review"
        summary = f"Audit needs review with {risk_level} unverified risk: {hypothesis[:180]}"
    elif sandbox_success is True and _exploit_signal(stderr):
        status = "failed"
        risk_level = "high"
        blocking_findings = blocking_findings or [
            {"title": "Sandbox exploit signal", "severity": "high", "rationale": "Sandbox output indicates exploit success."}
        ]
        summary = "Audit gate failed because sandbox output indicates exploit success."
    elif sandbox_error_type == "import_gate_blocked":
        import_gate = report.get("import_gate_result") or {}
        unsupported = import_gate.get("unsupported_imports") or []
        status = "needs_review"
        summary = "Sandbox not executed: environment does not support imports ({})。".format(", ".join(unsupported) if unsupported else "unknown")
    elif sandbox_error_type and sandbox_error_type not in ("quick_mode_skipped_docker", "none", "test_fail"):
        status = "passed"
        summary = f"Audit passed with warning: sandbox reported {sandbox_error_type} (non-blocking)."
    elif sandbox_error_type == "test_fail":
        status = "passed"
        summary = "Audit passed with warning: sandbox test failed without a clear exploit-blocked signal."
    elif risk_level == "medium":
        status = "passed"
        summary = f"Audit passed with warning (medium risk): {hypothesis[:180]}"
    else:
        status = "passed"
        summary = "Audit gate passed; no blocking high-risk finding was confirmed."

    return AuditGateResult(
        status=status,
        risk_level=risk_level,
        summary=summary,
        blocking_findings=blocking_findings,
        audit_job_id=job.id,
        final_report=report,
    )


def _emit(
    job: AuditJob,
    seq: int,
    message: str,
    payload: dict | None = None,
    *,
    source: str = "agent",
    level: str = "info",
) -> None:
    AuditEvent.objects.create(
        job=job,
        seq=seq,
        level=level,
        source=source,
        message=message,
        payload_json=payload or {},
    )


def _infer_risk_level(report: dict[str, Any]) -> str:
    explicit = str(report.get("risk_level") or report.get("severity") or "").strip().lower()
    if explicit in ("low", "medium", "high", "critical"):
        return explicit
    text = " ".join(
        str(report.get(key) or "")
        for key in ("vuln_hypothesis", "sandbox_test_summary", "sandbox_error_type")
    ).lower()
    if any(word in text for word in ("critical", "drain all", "total loss")):
        return "critical"
    if any(word in text for word in ("reentrancy", "oracle", "flashloan", "flash loan", "access control", "exploit")):
        return "high"
    if any(word in text for word in ("warning", "suspicious", "inconclusive", "unchecked")):
        return "medium"
    return "low"


def _blocking_findings(report: dict[str, Any], risk_level: str) -> list[dict[str, Any]]:
    findings = report.get("confirmed_findings") or report.get("findings") or []
    blocked: list[dict[str, Any]] = []
    if isinstance(findings, list):
        blocked.extend(
            item for item in findings
            if isinstance(item, dict)
            and str(item.get("severity") or item.get("risk") or "").lower() in ("high", "critical")
        )

    finding_results = report.get("finding_results") or []
    if isinstance(finding_results, list):
        for item in finding_results:
            if not isinstance(item, dict):
                continue
            status = str(item.get("final_status") or "").lower()
            severity = str(item.get("severity") or item.get("risk") or "").lower()
            verification_status = str(item.get("verification_status") or status).lower()
            if verification_status not in ("verified", "statically_supported", "confirmed_by_execution", "confirmed_by_code_review"):
                continue
            if severity not in ("high", "critical"):
                continue
            blocked.append(
                {
                    "title": str(item.get("title") or item.get("finding_id") or "Confirmed high-risk finding"),
                    "severity": severity,
                    "rationale": str(item.get("reason") or item.get("vuln_type") or "")[:500],
                    "finding_id": item.get("finding_id"),
                    "final_status": item.get("final_status"),
                    "verification_status": item.get("verification_status"),
                }
            )
    return blocked


def _review_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    review: list[dict[str, Any]] = []
    finding_results = report.get("finding_results") or []
    if not isinstance(finding_results, list):
        return review
    for item in finding_results:
        if not isinstance(item, dict):
            continue
        verification_status = str(item.get("verification_status") or item.get("final_status") or "").lower()
        severity = str(item.get("severity") or item.get("risk") or "").lower()
        if verification_status not in ("unverified_but_supported", "needs_review"):
            continue
        if severity not in ("medium", "high", "critical"):
            continue
        review.append(
            {
                "title": str(item.get("title") or item.get("finding_id") or "Unverified finding"),
                "severity": severity or "medium",
                "rationale": str(item.get("poc_error") or item.get("vuln_type") or "")[:500],
                "finding_id": item.get("finding_id"),
                "final_status": item.get("final_status"),
                "verification_status": verification_status,
            }
        )
    return review


def _max_risk_level(current: str, candidates: list[str]) -> str:
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    selected = current if current in order else "low"
    for candidate in candidates:
        normalized = str(candidate or "").strip().lower()
        if order.get(normalized, -1) > order.get(selected, 0):
            selected = normalized
    return selected


def _exploit_signal(text: str) -> bool:
    value = (text or "").lower()
    return any(token in value for token in ("exploit succeeded", "attack succeeded", "drained", "asserttrue"))


def _blocked_exploit_signal(text: str) -> bool:
    value = (text or "").lower()
    if "transfer failed" in value and any(
        token in value for token in ("reentrancy", "reentrant", "attacker", "attack")
    ):
        return True
    return any(
        token in value
        for token in (
            "reentrancyguard: reentrant call",
            "insufficient balance",
            "panic: arithmetic underflow",
            "arithmetic over/underflow",
            "expected revert",
        )
    )
