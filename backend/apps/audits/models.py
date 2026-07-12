from __future__ import annotations

from django.conf import settings
from django.db import models


class AuditJob(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued"
        RUNNING = "running"
        SUCCEEDED = "succeeded"
        FAILED = "failed"
        CANCELLED = "cancelled"

    class TriggerType(models.TextChoices):
        MANUAL = "manual", "Manual"
        SCHEDULED = "scheduled", "Scheduled"
        API = "api", "API"
        CI_CD = "cicd", "CI/CD"

    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    project = models.ForeignKey(
        "projects.Project", null=True, blank=True, on_delete=models.SET_NULL, related_name="audit_jobs"
    )
    parent_job = models.ForeignKey(
        "self", null=True, blank=True, on_delete=models.SET_NULL, related_name="child_jobs"
    )
    title = models.CharField(max_length=200, default="", blank=True)
    contract_name = models.CharField(max_length=120, default="", blank=True)
    trigger_type = models.CharField(max_length=32, default="manual")
    idempotency_key = models.CharField(max_length=128, default="", blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    mode = models.CharField(max_length=32, default="deep")
    model_id = models.CharField(max_length=128, default="", blank=True)
    input_contract = models.TextField()
    cancel_reason = models.CharField(max_length=255, default="", blank=True)
    cancel_requested = models.BooleanField(default=False)
    cancelled_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    contract_id = models.CharField(max_length=64, default="", blank=True, db_index=True)
    contract_summary = models.CharField(max_length=200, default="", blank=True)
    source_type = models.CharField(max_length=32, default="", blank=True)
    source_id = models.BigIntegerField(null=True, blank=True)
    gate_context = models.CharField(max_length=32, default="", blank=True)
    gate_status = models.CharField(max_length=32, default="", blank=True)
    gate_summary = models.JSONField(null=True, blank=True, default=None)


class AuditEvent(models.Model):
    job = models.ForeignKey(AuditJob, on_delete=models.CASCADE, related_name="events")
    seq = models.BigIntegerField()
    level = models.CharField(max_length=16, default="info")
    source = models.CharField(max_length=16, default="system")  # agent/tool/system
    message = models.TextField()
    payload_json = models.JSONField(default=dict, blank=True)
    ts = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["job", "seq"]),
        ]
