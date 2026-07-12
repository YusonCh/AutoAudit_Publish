from __future__ import annotations

from django.conf import settings
from django.db import models


class GenerationJob(models.Model):
    """Contract generation job"""

    class Status(models.TextChoices):
        QUEUED = "queued"
        RUNNING = "running"
        SUCCEEDED = "succeeded"
        FAILED = "failed"
        CANCELLED = "cancelled"
        NEEDS_REVIEW = "needs_review"
        REJECTED = "rejected"

    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.QUEUED
    )
    input_description = models.TextField(help_text="Natural-language requirement description")
    generated_contract = models.TextField(blank=True, default="")
    generated_test = models.TextField(blank=True, default="")
    generated_deploy = models.TextField(blank=True, default="")
    sandbox_result = models.JSONField(null=True, blank=True, default=None)
    final_package = models.JSONField(null=True, blank=True, default=None)
    error_message = models.TextField(blank=True, default="")

    # 软Relations project（后置迁移添加 FK 避免循环依赖）
    project_id = models.BigIntegerField(null=True, blank=True)
    contract_id = models.CharField(max_length=64, default="", blank=True, db_index=True)
    contract_summary = models.CharField(max_length=200, default="", blank=True)
    post_audit_job = models.ForeignKey(
        "audits.AuditJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="generation_gate_jobs",
    )
    audit_gate_status = models.CharField(max_length=32, default="", blank=True)
    audit_gate_summary = models.JSONField(null=True, blank=True, default=None)

    # Pattern recognition fields
    pattern_id = models.CharField(max_length=32, default="", blank=True, db_index=True)
    pattern_confidence = models.FloatField(null=True, blank=True, default=None)
    support_status = models.CharField(max_length=32, default="unknown", blank=True)
    refusal_reason = models.TextField(blank=True, default="")
    draft_status = models.CharField(max_length=32, default="", blank=True)
    output_mode = models.CharField(max_length=16, default="draft", blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)


class GenerationEvent(models.Model):
    """Generation job event stream"""

    job = models.ForeignKey(
        GenerationJob, on_delete=models.CASCADE, related_name="events"
    )
    seq = models.BigIntegerField()
    level = models.CharField(max_length=16, default="info")
    source = models.CharField(max_length=16, default="system")
    message = models.TextField()
    payload_json = models.JSONField(default=dict, blank=True)
    ts = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["job", "seq"]),
        ]
