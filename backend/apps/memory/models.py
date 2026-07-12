from __future__ import annotations

from django.conf import settings
from django.db import models


class MemorySnapshot(models.Model):
    """
    Long-term memory fragment compressed by the LLM.

    When the buffer reaches 30 entries or the session ends, the LLM compresses
    the raw dialogue into structured memory and persists it here.
    """

    class MemoryType(models.TextChoices):
        CONVERSATION = "conversation", "Conversation Memory"
        AUDIT_RESULT = "audit_result", "Audit Result"
        FIX_RESULT = "fix_result", "Fix Result"
        GENERATION_RESULT = "generation_result", "Generation Result"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="memory_snapshots",
    )
    guest_id = models.CharField(max_length=64, default="", blank=True)
    session = models.ForeignKey(
        "chat.ChatSession",
        on_delete=models.CASCADE,
        related_name="memory_snapshots",
    )

    # Compressed content.
    summary = models.TextField(
        help_text="LLM-compressed conversation summary (500-800 tokens)"
    )
    keywords = models.JSONField(
        default=list, blank=True,
        help_text='["reentrancy", "ERC20", "access_control"]'
    )
    entities = models.JSONField(
        default=dict, blank=True,
        help_text='{"contracts": [...], "vulns": [...], "techs": [...]}'
    )
    key_decisions = models.JSONField(
        default=list, blank=True,
        help_text='[{"decision": "...", "reason": "..."}]'
    )
    user_preferences = models.JSONField(
        default=dict, blank=True,
        help_text="Preferences such as coding style and focus areas"
    )

    # Source tracking.
    first_message_id = models.BigIntegerField(null=True, blank=True)
    last_message_id = models.BigIntegerField(null=True, blank=True)
    message_count = models.IntegerField(default=0)

    original_tokens = models.IntegerField(
        default=0, help_text="Estimated tokens in the original dialogue"
    )
    compressed_tokens = models.IntegerField(
        default=0, help_text="Compressed token count"
    )
    compression_ratio = models.FloatField(
        default=1.0, help_text="Compression ratio (compressed / original)"
    )

    # Flags.
    importance = models.FloatField(
        default=0.5,
        help_text="LLM-assessed importance from 0 to 1, used for sorting and pruning"
    )
    memory_type = models.CharField(
        max_length=32, choices=MemoryType.choices,
        default=MemoryType.CONVERSATION,
    )
    is_final = models.BooleanField(
        default=False,
        help_text="Whether this is the final merged summary at session end"
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Whether the user can manually archive or delete it"
    )

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["user", "-created_at"], name="mem_user_created_idx"),
            models.Index(fields=["session", "-created_at"], name="mem_session_created_idx"),
            models.Index(fields=["user", "is_active", "-importance"], name="mem_active_imp_idx"),
            models.Index(fields=["memory_type", "-created_at"], name="mem_type_created_idx"),
        ]
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return self.summary[:80]
