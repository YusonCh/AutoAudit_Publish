from __future__ import annotations

from django.conf import settings
from django.db import models


class DebateRoom(models.Model):
    """Multi-agent debate room attached to an audit job."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"
        SKIPPED = "skipped", "Skipped"

    audit_job = models.OneToOneField(
        "audits.AuditJob",
        on_delete=models.CASCADE,
        related_name="debate_room",
    )
    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="debate_rooms",
    )
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    summary = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["creator", "-created_at"], name="debate_creator_created_idx"),
            models.Index(fields=["status", "-created_at"], name="debate_status_created_idx"),
        ]


class DebateMessage(models.Model):
    """One role contribution inside a debate room."""

    class Role(models.TextChoices):
        ATTACKER = "attacker", "Attacker"
        DEFENDER = "defender", "Defender"
        JUDGE = "judge", "Judge"
        SYSTEM = "system", "System"

    room = models.ForeignKey(DebateRoom, on_delete=models.CASCADE, related_name="messages")
    seq = models.PositiveIntegerField()
    role = models.CharField(max_length=16, choices=Role.choices)
    content = models.TextField()
    payload_json = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["seq", "id"]
        unique_together = [["room", "seq"]]
        indexes = [
            models.Index(fields=["room", "seq"], name="debate_msg_room_seq_idx"),
            models.Index(fields=["role", "-created_at"], name="debate_msg_role_created_idx"),
        ]
