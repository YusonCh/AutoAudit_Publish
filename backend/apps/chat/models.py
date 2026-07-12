from __future__ import annotations

from django.conf import settings
from django.db import models


class ChatSession(models.Model):
    """Chat session"""

    class ContextType(models.TextChoices):
        NONE = "none", "No context"
        AUDIT = "audit", "Audit context"
        GENERATION = "generation", "Generation context"
        FIX = "fix", "Fix context"

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.CASCADE
    )
    title = models.CharField(max_length=255, default="New dialogue")
    context_type = models.CharField(
        max_length=32, choices=ContextType.choices, default=ContextType.NONE
    )
    context_id = models.BigIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]


class ChatMessage(models.Model):
    """Chat message"""

    class Role(models.TextChoices):
        USER = "user", "User"
        ASSISTANT = "assistant", "AI assistant"
        SYSTEM = "system", "System"

    session = models.ForeignKey(
        ChatSession, on_delete=models.CASCADE, related_name="messages"
    )
    role = models.CharField(max_length=16, choices=Role.choices)
    content = models.TextField()
    metadata_json = models.JSONField(default=dict, blank=True)
    tokens = models.IntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
