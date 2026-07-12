"""
Unified Supervisor Service

Orchestrate three-layer supervision:
  Layer 1 → fast rule checks (synchronous, 0ms)
  Layer 2 → signal derivation (synchronous, pure computation)
  Layer 3 → LLM deep review (async Celery, triggered only by severe signals)

Modes:
  - observation: side-channel recording, no blocking (default)
  - intervention: synchronously block on severe signals

Entry points:
  supervisor_review(run, step=None, state_snapshot=None) → SupervisorReview
  supervisor_sync_job(job_type, job_id, status, **kwargs)  → triggered when syncing job status
"""

from __future__ import annotations

from typing import Any

from django.db import transaction

from .models import SupervisorReview
from .rules import run_phase_rules
from .signals import derive_signals, signal_severity


# --- Severity → Verdict mapping for observation mode ---
_SEVERITY_VERDICT = {
    "low": SupervisorReview.Verdict.PASS,
    "medium": SupervisorReview.Verdict.WARN,
    "high": SupervisorReview.Verdict.WARN,
    "critical": SupervisorReview.Verdict.BLOCK,
}

# Severity levels blocked in intervention mode
_INTERVENTION_BLOCK_LEVELS = {"high", "critical"}


def supervisor_review(
    agent_run,
    *,
    step=None,
    state_snapshot: dict[str, Any] | None = None,
    mode: str = "observation",
) -> SupervisorReview:
    """
    Run one supervisor review through the three-layer funnel.

    Args:
        agent_run: AgentRun instance
        step: current AgentRunStep, optional
        state_snapshot: state snapshot injected by advance_run/sync_run_for_job
        mode: "observation" (default) or "intervention"

    Returns:
        SupervisorReview instance. If mode=intervention and verdict is block,
        the caller must check and handle review.should_block().
    """
    phase = agent_run.current_phase
    status = agent_run.status

    # ── Layer 1: Fast rule checks ──
    layer1 = run_phase_rules(state_snapshot, phase, status)

    # ── Layer 2: Signal derivation ──
    steps = list(agent_run.steps.order_by("seq"))
    layer2 = derive_signals(steps, status, phase)

    # ── Aggregate severity ──
    severity = _aggregate_severity(layer1.get("violations", []), layer2)
    all_passed = layer1.get("all_passed", True) and not layer2
    verdict = "warn" if not all_passed else "pass"

    # In intervention mode, upgrade verdict
    if mode == "intervention" and severity in _INTERVENTION_BLOCK_LEVELS:
        verdict = "block"

    # ── Layer 3 trigger decision ──
    deep_review_needed = _should_deep_review(
        severity=severity,
        signal_count=len(layer2),
        violation_count=len(layer1.get("violations", [])),
        mode=mode,
    )

    # ── Persist ──
    review = SupervisorReview.objects.create(
        agent_run=agent_run,
        step=step,
        matched_rules=layer1.get("matched_rules", []),
        rule_violations=layer1.get("violations", []),
        signals=layer2,
        signal_count=len(layer2),
        verdict=verdict,
        severity=severity,
        summary=_build_summary(layer1, layer2, severity),
        mode=mode,
        phase=phase,
        node=agent_run.current_node,
    )

    # ── Async Layer 3: Dispatch Celery task if needed ──
    if deep_review_needed:
        _trigger_deep_review(review)

    # ── Alerting: fire on block/warn verdicts ──
    _maybe_alert(review, agent_run)

    return review


def supervisor_sync_job(
    *,
    job_type: str,
    job_id: int,
    status: str,
    state_snapshot: dict[str, Any] | None = None,
    **kwargs,
) -> list[SupervisorReview]:
    """
    Run supervisor reviews when job status is synchronized.

    for internal calls from state_machine.sync_run_for_job().
    Run review for all matching AgentRuns.

    Returns:
        created SupervisorReview list
    """
    from apps.agent_router.models import AgentRun

    query = {
        "audit": {"audit_job_id": job_id},
        "generation": {"generation_job_id": job_id},
        "fix": {"fix_job_id": job_id},
    }.get(job_type)

    if not query:
        return []

    reviews = []
    for run in AgentRun.objects.filter(**query):
        review = supervisor_review(
            run,
            state_snapshot=state_snapshot,
            mode="observation",
        )
        reviews.append(review)

    return reviews


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _aggregate_severity(violations: list[dict], signals: dict) -> str:
    """Summarize Layer 1 + Layer 2 into final severity."""
    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    max_sev = 0

    for v in violations:
        s = v.get("severity", "low")
        max_sev = max(max_sev, severity_order.get(s, 0))

    signal_sev = signal_severity(signals)
    max_sev = max(max_sev, severity_order.get(signal_sev, 0))

    for level, order in severity_order.items():
        if order == max_sev:
            return level
    return "low"


def _should_deep_review(
    severity: str,
    signal_count: int,
    violation_count: int,
    mode: str,
) -> bool:
    """Decide whether to trigger Layer 3 LLM deep review."""
    # Only trigger in observation mode, and only for high+ severity
    if severity in ("high", "critical"):
        return True
    # Or when there are multiple signals
    if signal_count >= 2 and violation_count >= 1:
        return True
    # In intervention mode, always review
    if mode == "intervention" and (severity in ("medium", "high", "critical")):
        return True
    return False


def _trigger_deep_review(review: SupervisorReview) -> None:
    """Schedule Layer 3 review asynchronously after transaction commit."""
    from .deep_review import deep_review_task

    transaction.on_commit(lambda: deep_review_task.delay(review.pk))


def _build_summary(layer1: dict, layer2: dict, severity: str) -> str:
    """Generate human-readable review summary."""
    parts = []

    violations = layer1.get("violations", [])
    if violations:
        parts.append(f"Rule violations {len(violations)}: " + "; ".join(
            v.get("rule", "?") for v in violations[:3]
        ))

    if layer2:
        parts.append(f"Anomaly signals {len(layer2)}: " + ", ".join(layer2.keys()))

    if not parts:
        parts.append("Normal")

    parts.append(f"Severity: {severity}")
    return " | ".join(parts)


def _maybe_alert(review, agent_run) -> None:
    """Trigger alerts based on SupervisorReview verdict."""
    try:
        from apps.alerts.models import fire_supervisor_block, fire_supervisor_warn

        if review.verdict == SupervisorReview.Verdict.BLOCK:
            fire_supervisor_block(
                agent_run_id=agent_run.pk,
                review_id=review.pk,
                summary=review.summary,
                severity=review.severity,
            )
        elif review.verdict == SupervisorReview.Verdict.WARN and review.severity in ("high", "critical"):
            fire_supervisor_warn(
                agent_run_id=agent_run.pk,
                review_id=review.pk,
                summary=review.summary,
            )
    except ImportError:
        pass
    except Exception:
        logger = __import__("logging").getLogger("autoaudit.supervisor")
        logger.warning("Alert integration failed for review %s", review.pk, exc_info=True)
