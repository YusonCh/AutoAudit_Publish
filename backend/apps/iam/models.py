"""
IAM 数据模型：User profile、API Key、Usage records。
"""

from __future__ import annotations

import hashlib
import secrets

from django.conf import settings
from django.db import models
from django.utils import timezone


class UserProfile(models.Model):
    """User profile extension"""

    class Role(models.TextChoices):
        ADMIN = "admin", "Admin"
        AUDITOR = "auditor", "Auditor"
        USER = "user", "Standard user"
        GUEST = "guest", "Guest"

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="profile"
    )
    role = models.CharField(
        max_length=16, choices=Role.choices, default=Role.USER
    )
    avatar = models.URLField(blank=True, default="")
    organization = models.CharField(max_length=128, blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)


class ApiKey(models.Model):
    """API key management"""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="api_keys"
    )
    name = models.CharField(max_length=128, default="Default")
    key_prefix = models.CharField(max_length=12)  # ak_xxxx...
    key_hash = models.CharField(max_length=128, unique=True)
    is_active = models.BooleanField(default=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @classmethod
    def generate_key(cls) -> tuple[str, str, str]:
        """Generate API key and return (raw_key, prefix, hash)"""
        raw = f"ak_{secrets.token_urlsafe(32)}"
        prefix = raw[:12]
        key_hash = hashlib.sha256(raw.encode()).hexdigest()
        return raw, prefix, key_hash


class UsageRecord(models.Model):
    """LLM Usage records"""

    class AppType(models.TextChoices):
        AUDIT = "audit", "audit"
        GENERATION = "generation", "generate"
        FIX = "fix", "fix"
        CHAT = "chat", "Chat"
        ROUTER = "router", "Router"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="usage_records"
    )
    app = models.CharField(max_length=16, choices=AppType.choices)
    model = models.CharField(max_length=64, default="unknown")
    tokens_in = models.IntegerField(default=0)
    tokens_out = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)


class UserLLMConfig(models.Model):
    """User-provided LLM provider configuration."""

    class Provider(models.TextChoices):
        DEEPSEEK = "deepseek", "DeepSeek"
        KIMI = "kimi", "Kimi"
        GLM = "glm", "GLM"
        QWEN = "qwen", "Qwen"
        OPENAI = "openai", "OpenAI"
        COMPATIBLE = "compatible", "OpenAI Compatible"

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="llm_config"
    )
    provider = models.CharField(
        max_length=24, choices=Provider.choices, default=Provider.DEEPSEEK
    )
    base_url = models.URLField(blank=True, default="https://api.deepseek.com/v1")
    model_name = models.CharField(max_length=96, default="deepseek-v4-flash")
    api_key_encrypted = models.TextField(blank=True, default="")
    key_prefix = models.CharField(max_length=16, blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def has_key(self) -> bool:
        return bool(self.is_active and self.api_key_encrypted)


class DefaultLLMUsage(models.Model):
    """服务端default LLM Key 每日调用次数。"""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="default_llm_usage",
    )
    guest_id = models.CharField(max_length=64, blank=True, default="")
    app = models.CharField(max_length=16, choices=UsageRecord.AppType.choices)
    usage_date = models.DateField(default=timezone.localdate)
    calls = models.IntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = [["user", "guest_id", "app", "usage_date"]]
        indexes = [
            models.Index(fields=["user", "usage_date"]),
            models.Index(fields=["guest_id", "usage_date"]),
        ]


class LLMCallLog(models.Model):
    """Detailed LLM call metadata for Agent observability and cost control."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="llm_call_logs",
    )
    app = models.CharField(max_length=32, default="")
    workflow = models.CharField(max_length=64, default="", blank=True)
    node = models.CharField(max_length=64, default="", blank=True)
    model = models.CharField(max_length=96, default="unknown")
    provider = models.CharField(max_length=24, default="", blank=True)
    source = models.CharField(max_length=24, default="", blank=True)
    base_url = models.CharField(max_length=255, default="", blank=True)
    tokens_in = models.IntegerField(default=0)
    tokens_out = models.IntegerField(default=0)
    latency_ms = models.IntegerField(default=0)
    success = models.BooleanField(default=True)
    error_type = models.CharField(max_length=64, default="", blank=True)
    error_message = models.TextField(default="", blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["user", "-created_at"], name="iam_llmcall_user_id_50c87b_idx"),
            models.Index(fields=["app", "-created_at"], name="iam_llmcall_app_5c7a56_idx"),
            models.Index(fields=["workflow", "node"], name="iam_llmcall_wf_node_idx"),
        ]
