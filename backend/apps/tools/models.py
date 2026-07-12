"""
Tool registry data models.
"""

from __future__ import annotations

from django.db import models


class ToolDefinition(models.Model):
    """MCP tool registry."""

    class Category(models.TextChoices):
        SANDBOX = "sandbox", "Sandbox"
        LLM = "llm", "LLM"
        RAG = "rag", "Knowledge Retrieval"
        FILE_IO = "file_io", "File I/O"
        CONTRACT = "contract", "Contract"
        UTILITY = "utility", "Utility"
        OTHER = "other", "Other"

    name = models.CharField(max_length=128, unique=True)
    display_name = models.CharField(max_length=255, blank=True, default="")
    description = models.TextField(blank=True, default="")
    schema_json = models.JSONField(default=dict, blank=True)
    handler_path = models.CharField(max_length=512, blank=True, default="")
    category = models.CharField(
        max_length=32, choices=Category.choices, default=Category.OTHER
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["category", "name"]
