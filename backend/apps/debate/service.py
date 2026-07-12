from __future__ import annotations

import logging
from typing import Any

from django.utils import timezone

from langchain_core.messages import HumanMessage, SystemMessage

from apps.audits.models import AuditEvent, AuditJob
from apps.iam.llm_service import invoke_llm

from .models import DebateMessage, DebateRoom
from .prompts import (
    ATTACKER_SYSTEM,
    DEFENDER_SYSTEM,
    JUDGE_SYSTEM,
    attacker_prompt,
    defender_prompt,
    judge_prompt,
)

logger = logging.getLogger(__name__)


def run_debate_for_audit(
    *,
    audit_job: AuditJob,
    final_report: dict[str, Any],
    user=None,
    guest_id: str = "",
    model_id: str = "",
) -> DebateRoom:
    """Run attacker/defender/judge debate for a completed audit.

    Debate is best-effort for callers: this function records failure in the
    room and re-raises only if the caller chooses to do so.
    """

    room, _ = DebateRoom.objects.get_or_create(
        audit_job=audit_job,
        defaults={
            "creator": user if getattr(user, "is_authenticated", False) else None,
            "status": DebateRoom.Status.QUEUED,
        },
    )
    room.creator = user if getattr(user, "is_authenticated", False) else room.creator
    room.status = DebateRoom.Status.RUNNING
    room.started_at = room.started_at or timezone.now()
    room.error_message = ""
    room.save(update_fields=["creator", "status", "started_at", "error_message"])
    room.messages.all().delete()

    try:
        _message(room, 1, DebateMessage.Role.SYSTEM, "Debate room started.", {"audit_job_id": audit_job.id})

        attacker = invoke_llm(
            app="audit",
            workflow="debate_room",
            node="attacker",
            messages=[
                SystemMessage(content=ATTACKER_SYSTEM),
                HumanMessage(content=attacker_prompt(audit_job.input_contract, final_report)),
            ],
            user=user,
            guest_id=guest_id,
            model_id=model_id,
            temperature=0.2,
            max_tokens=900,
            expect_json=True,
        )
        attacker_payload = attacker.parsed_json or {}
        _message(room, 2, DebateMessage.Role.ATTACKER, attacker.content, attacker_payload)

        defender = invoke_llm(
            app="audit",
            workflow="debate_room",
            node="defender",
            messages=[
                SystemMessage(content=DEFENDER_SYSTEM),
                HumanMessage(content=defender_prompt(audit_job.input_contract, final_report, attacker_payload)),
            ],
            user=user,
            guest_id=guest_id,
            model_id=model_id,
            temperature=0.2,
            max_tokens=900,
            expect_json=True,
        )
        defender_payload = defender.parsed_json or {}
        _message(room, 3, DebateMessage.Role.DEFENDER, defender.content, defender_payload)

        judge = invoke_llm(
            app="audit",
            workflow="debate_room",
            node="judge",
            messages=[
                SystemMessage(content=JUDGE_SYSTEM),
                HumanMessage(content=judge_prompt(final_report, attacker_payload, defender_payload)),
            ],
            user=user,
            guest_id=guest_id,
            model_id=model_id,
            temperature=0.1,
            max_tokens=900,
            expect_json=True,
        )
        judge_payload = _sanitize_judge_payload(judge.parsed_json or {}, final_report)
        _message(room, 4, DebateMessage.Role.JUDGE, judge.content, judge_payload)

        summary = {
            "attacker": attacker_payload,
            "defender": defender_payload,
            "judge": judge_payload,
        }
        room.summary = summary
        room.status = DebateRoom.Status.SUCCEEDED
        room.finished_at = timezone.now()
        room.save(update_fields=["summary", "status", "finished_at"])
        AuditEvent.objects.create(
            job=audit_job,
            seq=_next_event_seq(audit_job),
            level="info",
            source="agent",
            message="Debate room completed",
            payload_json={"debate_room_id": room.id, "debate_summary": summary},
        )
        return room
    except Exception as exc:
        logger.warning("Debate room failed for audit job %s: %s", audit_job.id, exc)
        room.status = DebateRoom.Status.FAILED
        room.error_message = str(exc)
        room.finished_at = timezone.now()
        room.save(update_fields=["status", "error_message", "finished_at"])
        _message(
            room,
            99,
            DebateMessage.Role.SYSTEM,
            f"Debate room failed: {exc}",
            {"error_type": exc.__class__.__name__, "error_message": str(exc)},
        )
        AuditEvent.objects.create(
            job=audit_job,
            seq=_next_event_seq(audit_job),
            level="warning",
            source="agent",
            message="Debate room failed",
            payload_json={
                "debate_room_id": room.id,
                "error_type": exc.__class__.__name__,
                "error_message": str(exc),
            },
        )
        return room


def _message(room: DebateRoom, seq: int, role: str, content: str, payload: dict | None = None) -> DebateMessage:
    return DebateMessage.objects.create(
        room=room,
        seq=seq,
        role=role,
        content=content or "",
        payload_json=payload or {},
    )


def _sanitize_judge_payload(payload: dict[str, Any], final_report: dict[str, Any]) -> dict[str, Any]:
    """Keep persisted debate findings aligned with runtime evidence."""
    if not isinstance(payload, dict):
        return {}

    report = final_report or {}
    differential = report.get("differential_evidence") or {}
    execution_confirmed = (
        report.get("sandbox_success") is True
        and isinstance(differential, dict)
        and differential.get("confirmed") is True
    )
    if execution_confirmed:
        return payload

    confirmed = payload.get("confirmed_findings") or []
    disputed = payload.get("disputed_findings") or []
    if not isinstance(confirmed, list):
        confirmed = []
    if not isinstance(disputed, list):
        disputed = []

    kept: list[dict[str, Any]] = []
    moved: list[dict[str, Any]] = []
    for item in confirmed:
        if not isinstance(item, dict):
            continue
        text = " ".join(str(item.get(key) or "") for key in ("title", "rationale", "evidence"))
        if _is_poc_dependent(text):
            moved.append(
                {
                    "title": str(item.get("title") or "PoC-dependent finding"),
                    "reason": (
                        "Moved from confirmed_findings because sandbox_success is false or "
                        "differential_evidence.confirmed is false. Treat as code-review evidence "
                        "requiring a passing PoC before calling it sandbox-confirmed."
                    ),
                    "original_severity": item.get("severity"),
                    "original_rationale": item.get("rationale"),
                }
            )
        else:
            kept.append(item)

    if moved:
        payload = dict(payload)
        payload["confirmed_findings"] = kept
        payload["disputed_findings"] = disputed + moved
        payload["runtime_evidence_note"] = (
            "Sandbox execution did not confirm the generated PoC; PoC-dependent findings were "
            "downgraded to needs_review/disputed by AutoAudit runtime guard."
        )
        if not kept and str(payload.get("verdict") or "").lower() in ("vulnerable", "critical"):
            payload["verdict"] = "needs_review"
    return payload


def _is_poc_dependent(text: str) -> bool:
    value = (text or "").lower()
    return any(
        token in value
        for token in (
            "poc",
            "sandbox",
            "donation",
            "profit",
            "redeem",
            "share price",
            "differential",
            "execution confirmed",
        )
    )


def _next_event_seq(job: AuditJob) -> int:
    last = job.events.order_by("-seq").first()
    return int(getattr(last, "seq", 0) or 0) + 1
