"""Artifact data model."""

from __future__ import annotations

from django.conf import settings
from django.db import models


class Artifact(models.Model):
    """Artifact: PoC code, audit reports, contract packages, and related outputs."""

    class ArtifactType(models.TextChoices):
        POC = "poc", "PoC test code"
        REPORT = "report", "Audit report"
        CONTRACT = "contract", "Contract code"
        PACKAGE = "package", "Complete code package"
        OTHER = "other", "Other"

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    project = models.ForeignKey(
        "projects.Project", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="artifacts"
    )
    name = models.CharField(max_length=255)
    artifact_type = models.CharField(
        max_length=16, choices=ArtifactType.choices, default=ArtifactType.OTHER
    )
    content = models.TextField(blank=True, default="")
    file_path = models.CharField(max_length=512, blank=True, default="")
    size_bytes = models.IntegerField(default=0)

    # Related source task.
    source_type = models.CharField(max_length=16, blank=True, default="")  # audit/generation/fix
    source_id = models.BigIntegerField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
