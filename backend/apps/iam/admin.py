from __future__ import annotations

from django.contrib import admin

from .models import ApiKey, DefaultLLMUsage, LLMCallLog, UsageRecord, UserLLMConfig, UserProfile


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "organization", "role", "created_at")
    search_fields = ("user__username", "user__email", "organization", "role")


@admin.register(ApiKey)
class ApiKeyAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "name", "key_prefix", "is_active", "created_at", "last_used_at")
    list_filter = ("is_active", "created_at")
    search_fields = ("user__username", "user__email", "name", "key_prefix")
    readonly_fields = ("key_hash", "key_prefix", "created_at", "last_used_at")


@admin.register(UsageRecord)
class UsageRecordAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "app", "model", "tokens_in", "tokens_out", "created_at")
    list_filter = ("app", "model", "created_at")
    search_fields = ("user__username", "user__email", "model")
    readonly_fields = ("created_at",)


@admin.register(UserLLMConfig)
class UserLLMConfigAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "provider", "model_name", "has_api_key", "is_active", "updated_at")
    list_filter = ("provider", "model_name", "is_active")
    search_fields = ("user__username", "user__email", "model_name")
    readonly_fields = ("created_at", "updated_at")

    @admin.display(boolean=True, description="API Key")
    def has_api_key(self, obj: UserLLMConfig) -> bool:
        return obj.has_key()


@admin.register(DefaultLLMUsage)
class DefaultLLMUsageAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "guest_id", "app", "usage_date", "calls", "updated_at")
    list_filter = ("app", "usage_date")
    search_fields = ("user__username", "user__email", "guest_id")
    readonly_fields = ("updated_at",)


@admin.register(LLMCallLog)
class LLMCallLogAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "user",
        "app",
        "workflow",
        "node",
        "model",
        "source",
        "success",
        "tokens_in",
        "tokens_out",
        "latency_ms",
        "created_at",
    )
    list_filter = ("app", "workflow", "node", "success", "source", "model", "created_at")
    search_fields = (
        "user__username",
        "user__email",
        "workflow",
        "node",
        "model",
        "error_type",
        "error_message",
    )
    readonly_fields = (
        "user",
        "app",
        "workflow",
        "node",
        "model",
        "provider",
        "source",
        "base_url",
        "tokens_in",
        "tokens_out",
        "latency_ms",
        "success",
        "error_type",
        "error_message",
        "created_at",
    )
