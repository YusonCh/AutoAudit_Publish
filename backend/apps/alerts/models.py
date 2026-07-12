from __future__ import annotations

import json
import logging
from typing import Any

import requests
from celery import shared_task
from django.conf import settings
from django.db import models
from django.utils import timezone

logger = logging.getLogger("autoaudit.alerts")


class AlertRule(models.Model):
    """Alert rule: defines when alerts trigger"""

    class EventType(models.TextChoices):
        SUPERVISOR_BLOCK = "supervisor_block", "Supervisor BLOCK"
        SUPERVISOR_WARN = "supervisor_warn", "Supervisor WARN"
        GUARDRAIL_BLOCK = "guardrail_block", "Guardrail BLOCK"
        LLM_FAILURE = "llm_failure", "LLM Call Failure"
        LLM_FAILURE_RATE = "llm_failure_rate", "LLM Failure Rate > Threshold"
        QUOTA_EXHAUSTED = "quota_exhausted", "Quota Exhausted"
        WORKFLOW_FAILED = "workflow_failed", "Workflow Failed"
        REVIEW_TIMEOUT = "review_timeout", "Review Timeout"

    name = models.CharField(max_length=128)
    event_type = models.CharField(max_length=32, choices=EventType.choices)
    description = models.TextField(default="", blank=True)

    # Trigger conditions
    severity_threshold = models.CharField(
        max_length=16,
        default="high",
        choices=[("low", "low"), ("medium", "medium"), ("high", "high"), ("critical", "critical")],
        help_text="Trigger only when event severity is >= this threshold",
    )
    failure_rate_threshold = models.FloatField(
        default=0.3,
        help_text="LLM failure-rate threshold (event_type=llm_failure_rate)",
    )

    # Channel configuration
    channels = models.JSONField(
        default=list,
        help_text='["slack", "email", "log"] enabled notification channels',
    )
    slack_webhook = models.CharField(
        max_length=512, default="", blank=True,
        help_text="Slack incoming webhook URL",
    )
    email_recipients = models.JSONField(
        default=list, blank=True,
        help_text='["admin@example.com"]',
    )

    # Cooldown
    cooldown_seconds = models.IntegerField(
        default=300,
        help_text="Minimum interval in seconds between alerts for the same rule",
    )

    is_enabled = models.BooleanField(default=True)
    last_triggered_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def is_cooling_down(self) -> bool:
        if not self.last_triggered_at:
            return False
        elapsed = (timezone.now() - self.last_triggered_at).total_seconds()
        return elapsed < self.cooldown_seconds

    class Meta:
        indexes = [
            models.Index(fields=["event_type", "is_enabled"], name="alert_rule_type_en_idx"),
        ]


class AlertEvent(models.Model):
    """Alert event: one instance for each alert trigger"""

    class Level(models.TextChoices):
        INFO = "info", "Info"
        WARNING = "warning", "Warning"
        ERROR = "error", "Error"
        CRITICAL = "critical", "Critical"

    rule = models.ForeignKey(
        AlertRule, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="events",
    )
    event_type = models.CharField(max_length=32)
    level = models.CharField(max_length=16, choices=Level.choices, default=Level.WARNING)

    title = models.CharField(max_length=256)
    message = models.TextField(default="", blank=True)

    # Relations
    agent_run_id = models.IntegerField(null=True, blank=True)
    supervisor_review_id = models.IntegerField(null=True, blank=True)
    guardrail_log_id = models.IntegerField(null=True, blank=True)

    # Channel send results
    channels_sent = models.JSONField(default=list, blank=True)
    channels_failed = models.JSONField(default=dict, blank=True)

    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["event_type", "-created_at"], name="alert_ev_type_created_idx"),
            models.Index(fields=["level", "-created_at"], name="alert_ev_level_created_idx"),
            models.Index(fields=["agent_run_id"], name="alert_ev_run_idx"),
        ]
        ordering = ["-created_at"]


# ──────────────────────────────────────────────
# Alert Service
# ──────────────────────────────────────────────

class AlertService:
    """Unified alert service: rule matching plus multi-channel sending"""

    def fire(
        self,
        *,
        event_type: str,
        title: str,
        message: str = "",
        level: str = "warning",
        severity: str = "medium",
        agent_run_id: int | None = None,
        supervisor_review_id: int | None = None,
        guardrail_log_id: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AlertEvent | None:
        """Trigger alert. Match rules first, then send through configured rule channels."""
        # Match enabled rules
        rules = AlertRule.objects.filter(
            event_type=event_type,
            is_enabled=True,
        )

        if not rules.exists():
            # Create an event when no rule matches; persist it only.
            return AlertEvent.objects.create(
                event_type=event_type,
                level=level,
                title=title,
                message=message,
                agent_run_id=agent_run_id,
                supervisor_review_id=supervisor_review_id,
                guardrail_log_id=guardrail_log_id,
                metadata=metadata or {},
            )

        event = None
        for rule in rules:
            if rule.is_cooling_down():
                continue

            sev_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            if sev_order.get(severity, 0) < sev_order.get(rule.severity_threshold, 1):
                continue

            # Create event
            event = AlertEvent.objects.create(
                rule=rule,
                event_type=event_type,
                level=level,
                title=title,
                message=message,
                agent_run_id=agent_run_id,
                supervisor_review_id=supervisor_review_id,
                guardrail_log_id=guardrail_log_id,
                metadata=metadata or {},
            )

            # Send
            channels_sent, channels_failed = self._dispatch(rule, event)
            event.channels_sent = channels_sent
            event.channels_failed = dict(channels_failed) if channels_failed else {}
            event.save(update_fields=["channels_sent", "channels_failed"])

            # Update cooldown timestamp.
            AlertRule.objects.filter(pk=rule.pk).update(last_triggered_at=timezone.now())

        if event is None and rules.exists():
            event = AlertEvent.objects.create(
                event_type=event_type,
                level=level,
                title=title,
                message=f"[cooled down] {message}",
                agent_run_id=agent_run_id,
                metadata=metadata or {},
            )

        return event

    def _dispatch(self, rule: AlertRule, event: AlertEvent) -> tuple[list[str], dict[str, str]]:
        sent = []
        failed = {}
        channels = [c.lower() for c in (rule.channels or [])]

        for channel in channels:
            try:
                if channel == "slack":
                    self._send_slack(rule, event)
                elif channel == "email":
                    self._send_email(rule, event)
                elif channel == "log":
                    self._send_log(rule, event)
                sent.append(channel)
            except Exception as e:
                failed[channel] = str(e)

        return sent, failed

    def _send_slack(self, rule: AlertRule, event: AlertEvent) -> None:
        if not rule.slack_webhook:
            return
        payload = {
            "text": f"*[{event.get_level_display()}] {event.title}*\n{event.message}",
            "attachments": [
                {
                    "fields": [
                        {"title": "Type", "value": event.event_type, "short": True},
                        {"title": "Time", "value": event.created_at.isoformat(), "short": True},
                    ]
                }
            ],
        }
        resp = requests.post(rule.slack_webhook, json=payload, timeout=5)
        resp.raise_for_status()

    def _send_email(self, rule: AlertRule, event: AlertEvent) -> None:
        # Send through Django email; EMAIL_BACKEND must be configured.
        if not rule.email_recipients:
            return
        from django.core.mail import send_mail
        admins = getattr(settings, "ADMINS", [])
        if not admins and not rule.email_recipients:
            return
        recipients = rule.email_recipients or [a[1] for a in admins]
        send_mail(
            subject=f"[AutoAudit Alert] {event.title}",
            message=event.message,
            from_email=getattr(settings, "DEFAULT_FROM_EMAIL", "alerts@autoaudit.local"),
            recipient_list=recipients,
            fail_silently=True,
        )

    def _send_log(self, rule: AlertRule, event: AlertEvent) -> None:
        level_map = {
            "info": logging.INFO,
            "warning": logging.WARNING,
            "error": logging.ERROR,
            "critical": logging.CRITICAL,
        }
        logger.log(
            level_map.get(event.level, logging.WARNING),
            "[ALERT %s] %s: %s",
            event.event_type, event.title, event.message,
        )


# Global singleton
alert_service = AlertService()


# ──────────────────────────────────────────────
# Convenience trigger functions for other modules
# ──────────────────────────────────────────────

def fire_supervisor_block(
    agent_run_id: int,
    review_id: int,
    summary: str = "",
    severity: str = "high",
) -> None:
    alert_service.fire(
        event_type=AlertRule.EventType.SUPERVISOR_BLOCK,
        title="Supervisor Blocked Agent Run",
        message=f"Run #{agent_run_id} blocked by supervisor:\n{summary}",
        level="warning" if severity == "high" else "error",
        severity=severity,
        agent_run_id=agent_run_id,
        supervisor_review_id=review_id,
    )


def fire_supervisor_warn(
    agent_run_id: int,
    review_id: int,
    summary: str = "",
) -> None:
    alert_service.fire(
        event_type=AlertRule.EventType.SUPERVISOR_WARN,
        title="Supervisor Warning on Agent Run",
        message=f"Run #{agent_run_id} has supervisor warnings:\n{summary}",
        level="warning",
        severity="medium",
        agent_run_id=agent_run_id,
        supervisor_review_id=review_id,
    )


def fire_guardrail_block(
    guardrail_log_id: int,
    blocked_reason: str = "",
) -> None:
    alert_service.fire(
        event_type=AlertRule.EventType.GUARDRAIL_BLOCK,
        title="Guardrail Blocked Request",
        message=f"Prompt guardrail blocked a request. Reason: {blocked_reason}",
        level="error",
        severity="high",
        guardrail_log_id=guardrail_log_id,
    )


def fire_llm_failure(
    app: str = "",
    error: str = "",
    agent_run_id: int | None = None,
) -> None:
    alert_service.fire(
        event_type=AlertRule.EventType.LLM_FAILURE,
        title=f"LLM Call Failed [{app}]",
        message=f"LLM call failed in app={app}: {error[:300]}",
        level="error",
        severity="medium",
        agent_run_id=agent_run_id,
    )


def fire_quota_exhausted(
    user_id: int | None = None,
) -> None:
    alert_service.fire(
        event_type=AlertRule.EventType.QUOTA_EXHAUSTED,
        title="Default LLM Quota Exhausted",
        message=f"Daily default LLM quota exhausted{' for user ' + str(user_id) if user_id else ''}.",
        level="error",
        severity="high",
        metadata={"user_id": user_id},
    )


# ──────────────────────────────────────────────
# Celery: LLM failure-rate check
# ──────────────────────────────────────────────

@shared_task(name="alert_check_llm_failure_rate")
def check_llm_failure_rate() -> None:
    """Periodically check LLM call failure rate and alert when it exceeds the threshold."""
    from django.utils import timezone

    window_start = timezone.now() - timezone.timedelta(minutes=15)

    from apps.iam.models import LLMCallLog

    total = LLMCallLog.objects.filter(created_at__gte=window_start).count()
    if total == 0:
        return
    failed = LLMCallLog.objects.filter(created_at__gte=window_start, success=False).count()
    rate = failed / total

    rules = AlertRule.objects.filter(
        event_type=AlertRule.EventType.LLM_FAILURE_RATE,
        is_enabled=True,
    )
    for rule in rules:
        if rate >= rule.failure_rate_threshold and not rule.is_cooling_down():
            alert_service.fire(
                event_type=AlertRule.EventType.LLM_FAILURE_RATE,
                title=f"LLM Failure Rate Exceeded: {rate:.1%}",
                message=f"Failed {failed}/{total} LLM calls in last 15 min (threshold: {rule.failure_rate_threshold:.0%}).",
                level="critical" if rate > 0.5 else "error",
                severity="critical" if rate > 0.5 else "high",
            )
            AlertRule.objects.filter(pk=rule.pk).update(last_triggered_at=timezone.now())
