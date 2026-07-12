"""
Layer 3: Async LLM Deep Review (runs only when signals trigger it)

Asynchronously call the LLM through Celery to deeply review supervisor signals.
Normally inactive; triggered only when Layer 2 produces a severe signal.

Review output:
  - verdict: approve / warn / block / escalate
  - reason: brief reason
  - suggestions: recommended actions
"""

from __future__ import annotations

from typing import Any

from celery import shared_task
from django.utils import timezone

from apps.iam.llm_service import invoke_llm


DEEP_REVIEW_SYSTEM_PROMPT = """\
You are AutoAudit's Agent Supervisor. Your job is to review anomaly signals
detected during an automated smart-contract workflow and decide:

1. Is this a real problem or a false alarm?
2. If real, should the agent: proceed (approve), warn (warn), stop (block),
   or escalate to a human (escalate)?

Consider:
- The current phase of the workflow
- The nature of the anomaly signals
- Whether the violation is routine (e.g. slow Docker) or dangerous
- Whether the agent is stuck in a loop

Output ONLY valid JSON with these fields:
{
  "verdict": "approve" | "warn" | "block" | "escalate",
  "reason": "short reason in English",
  "suggestions": ["action 1", "action 2"]
}
"""


@shared_task(
    bind=True,
    max_retries=1,
    default_retry_delay=30,
    name="supervisor_deep_review",
)
def deep_review_task(self, review_id: int) -> dict[str, Any]:
    """
    Asynchronous LLM deep review.

    Args:
        review_id: SupervisorReview primary key
    """
    from apps.supervisor.models import SupervisorReview

    try:
        review = SupervisorReview.objects.select_related("agent_run").get(pk=review_id)
    except SupervisorReview.DoesNotExist:
        return {"error": f"review {review_id} not found"}

    signals = review.signals or {}
    violations = review.rule_violations or []
    phase = review.phase or "unknown"
    run = review.agent_run

    # Build context
    context_parts = [
        f"Workflow: {run.validated_workflow or run.selected_workflow or 'unknown'}",
        f"Phase: {phase}",
        f"Status: {run.status}",
        f"Progress: {run.progress}%",
    ]

    # Rule violations
    if violations:
        context_parts.append(f"Rule violations ({len(violations)}):")
        for v in violations[:5]:
            context_parts.append(f"  - [{v.get('severity', '?')}] {v.get('rule', '?')}: {v.get('detail', '')}")

    # Signals
    if signals:
        context_parts.append(f"Anomaly signals ({len(signals)}):")
        for name, payload in list(signals.items())[:5]:
            context_parts.append(f"  - {name}: {payload}")

    context_parts.append(f"Error (if any): {run.error_type} {run.error_message}")

    user_prompt = "\n".join(context_parts)

    try:
        result = invoke_llm(
            system=DEEP_REVIEW_SYSTEM_PROMPT,
            user=user_prompt,
            expect_json=True,
            max_tokens=200,
            temperature=0.3,
            app="supervisor",
        )

        parsed = result.parsed_json or {}
        review.deep_review_result = parsed
        review.deep_review_triggered = True

        # Map LLM verdict to model Verdict
        llm_verdict = parsed.get("verdict", "approve")
        if llm_verdict == "block":
            review.verdict = SupervisorReview.Verdict.BLOCK
        elif llm_verdict == "warn":
            review.verdict = SupervisorReview.Verdict.WARN
        elif llm_verdict == "escalate":
            review.verdict = SupervisorReview.Verdict.BLOCK
        else:
            review.verdict = SupervisorReview.Verdict.PASS

        review.summary = parsed.get("reason", review.summary or "")
        review.save(update_fields=["deep_review_triggered", "deep_review_result",
                                    "verdict", "summary"])

        return parsed

    except Exception as exc:
        review.deep_review_triggered = True
        review.deep_review_result = {"error": str(exc)}
        review.summary = f"LLM deep review failed: {str(exc)[:200]}"
        review.save(update_fields=["deep_review_triggered", "deep_review_result",
                                    "summary"])
        raise self.retry(exc=exc)
