from __future__ import annotations

from django.conf import settings
from django.db import models


class FixJob(models.Model):
    """Vulnerability fix job"""

    class Status(models.TextChoices):
        QUEUED = "queued"
        RUNNING = "running"
        SUCCEEDED = "succeeded"
        FAILED = "failed"
        CANCELLED = "cancelled"
        REJECTED = "rejected"
        NEEDS_REVIEW = "needs_review"

    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    audit_job = models.ForeignKey(
        "audits.AuditJob", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="fix_jobs"
    )
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.QUEUED
    )
    original_contract = models.TextField()
    vuln_report = models.JSONField(null=True, blank=True, default=None)
    fix_plan = models.TextField(blank=True, default="")
    fixed_contract = models.TextField(blank=True, default="")
    fix_patch = models.TextField(blank=True, default="")
    re_audit_result = models.JSONField(null=True, blank=True, default=None)
    final_report = models.JSONField(null=True, blank=True, default=None)
    error_message = models.TextField(blank=True, default="")
    project_id = models.BigIntegerField(null=True, blank=True)
    contract_id = models.CharField(max_length=64, default="", blank=True, db_index=True)
    contract_summary = models.CharField(max_length=200, default="", blank=True)
    post_audit_job = models.ForeignKey(
        "audits.AuditJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="fix_gate_jobs",
    )
    audit_gate_status = models.CharField(max_length=32, default="", blank=True)
    audit_gate_summary = models.JSONField(null=True, blank=True, default=None)

    # Pattern policy fields
    pattern_id = models.CharField(max_length=32, default="", blank=True, db_index=True)
    issue_class = models.CharField(max_length=32, default="", blank=True)
    repairable = models.BooleanField(null=True, blank=True, default=None)
    refusal_reason = models.TextField(blank=True, default="")
    suggestions_json = models.JSONField(null=True, blank=True, default=None)
    output_mode = models.CharField(max_length=16, default="patch", blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)


class FixEvent(models.Model):
    """Fix job event stream"""

    job = models.ForeignKey(FixJob, on_delete=models.CASCADE, related_name="events")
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
