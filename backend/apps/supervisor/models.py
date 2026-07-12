from __future__ import annotations

from django.conf import settings
from django.db import models


class SupervisorReview(models.Model):
    """
    Supervisor review record: side-channel review result produced on each agent state transition.

    Modes:
      - observation (default): record only, no blocking, auditable later
      - intervention: synchronously block on severe signals
    """

    class Verdict(models.TextChoices):
        PASS = "pass", "Pass"
        WARN = "warn", "Warn"
        BLOCK = "block", "Block"
        PENDING = "pending", "Pending LLM Review"

    class Severity(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        CRITICAL = "critical", "Critical"

    agent_run = models.ForeignKey(
        "agent_router.AgentRun",
        on_delete=models.CASCADE,
        related_name="supervisor_reviews",
    )
    step = models.ForeignKey(
        "agent_router.AgentRunStep",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="supervisor_reviews",
    )

    # --- Layer 1: fast rule checks ---
    matched_rules = models.JSONField(default=list, blank=True)
    rule_violations = models.JSONField(default=list, blank=True)

    # --- Layer 2: metric signals ---
    signals = models.JSONField(default=dict, blank=True)
    signal_count = models.PositiveSmallIntegerField(default=0)

    # --- Layer 3: LLM deep review (runs asynchronously only when signals trigger it) ---
    deep_review_triggered = models.BooleanField(default=False)
    deep_review_result = models.JSONField(default=dict, blank=True)

    # --- Combined verdict ---
    verdict = models.CharField(
        max_length=16, choices=Verdict.choices, default=Verdict.PASS
    )
    severity = models.CharField(
        max_length=16, choices=Severity.choices, default=Severity.LOW
    )
    summary = models.TextField(default="", blank=True)

    # --- context ---
    mode = models.CharField(
        max_length=16,
        choices=[("observation", "Observation"), ("intervention", "Intervention")],
        default="observation",
    )
    phase = models.CharField(max_length=32, default="", blank=True)
    node = models.CharField(max_length=64, default="", blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["agent_run", "-created_at"], name="supv_run_created_idx"),
            models.Index(fields=["verdict", "-created_at"], name="supv_verdict_created_idx"),
            models.Index(fields=["severity", "-created_at"], name="supv_severity_created_idx"),
        ]
        ordering = ["-created_at"]
