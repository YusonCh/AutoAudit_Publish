from __future__ import annotations

from django.conf import settings
from django.db import models


class GuardrailLog(models.Model):
    """Prompt-safety decision log for LLM-bound requests."""

    class RiskLevel(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"

    class Action(models.TextChoices):
        ALLOW = "allow", "Allow"
        SANITIZE = "sanitize", "Sanitize"
        BLOCK = "block", "Block"

    class Source(models.TextChoices):
        RULES = "rules", "Rules"
        CLASSIFIER = "classifier", "Classifier"
        RULES_AND_CLASSIFIER = "rules_and_classifier", "Rules and Classifier"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="guardrail_logs",
    )
    guest_id = models.CharField(max_length=64, blank=True, default="")

    app = models.CharField(max_length=32)
    workflow = models.CharField(max_length=64, blank=True, default="")
    node = models.CharField(max_length=64, blank=True, default="")

    risk_level = models.CharField(max_length=16, choices=RiskLevel.choices)
    action = models.CharField(max_length=16, choices=Action.choices)
    source = models.CharField(max_length=32, choices=Source.choices)

    risk_score = models.PositiveSmallIntegerField(default=0)
    categories = models.JSONField(default=list, blank=True)
    matched_rules = models.JSONField(default=list, blank=True)

    classifier_model = models.CharField(max_length=96, blank=True, default="")
    classifier_reason = models.TextField(blank=True, default="")
    classifier_confidence = models.FloatField(null=True, blank=True)

    original_excerpt = models.TextField(blank=True, default="")
    sanitized_excerpt = models.TextField(blank=True, default="")
    content_hash = models.CharField(max_length=64, db_index=True)

    blocked_reason = models.CharField(max_length=255, blank=True, default="")
    metadata = models.JSONField(default=dict, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["app", "-created_at"], name="guard_app_created_idx"),
            models.Index(fields=["action", "-created_at"], name="guard_action_created_idx"),
            models.Index(fields=["risk_level", "-created_at"], name="guard_risk_created_idx"),
            models.Index(fields=["user", "-created_at"], name="guard_user_created_idx"),
        ]
